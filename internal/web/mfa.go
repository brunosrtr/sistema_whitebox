package web

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"rsc.io/qr"

	"sistema-seguro/internal/auth"
	"sistema-seguro/internal/store"
)

const (
	mfaCookieName = "__Host-mfa"
	mfaIssuer     = "Sistema Seguro"
)

func setMFACookie(w http.ResponseWriter, tok string) {
	http.SetCookie(w, &http.Cookie{
		Name: mfaCookieName, Value: tok, Path: "/",
		MaxAge: int(store.MFAChallengeTTL.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

func clearMFACookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: mfaCookieName, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

// ---------- verificação ----------

// checkTOTP confere um código TOTP do usuário e o consome. O mesmo código
// não passa duas vezes, nem em requisições simultâneas (o UPDATE é atômico).
func (s *Server) checkTOTP(ctx context.Context, userID, code string) (bool, error) {
	if !auth.IsTOTPFormat(code) {
		return false, nil
	}
	// Reserva a tentativa no contador persistente ANTES de conferir
	// (devolve store.ErrMFALocked no teto).
	if err := s.st.ReserveMFAGuess(ctx, userID); err != nil {
		return false, err
	}
	sealed, last, err := s.st.MFASecret(ctx, userID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	secret, err := s.mfa.Open(userID, sealed)
	if err != nil {
		return false, err // segredo adulterado ou chave errada: erro interno, não "código errado"
	}
	step, ok := auth.VerifyTOTP(secret, code, s.now(), last)
	if !ok {
		return false, nil
	}
	ok, err = s.st.ConsumeMFAStep(ctx, userID, step)
	if err != nil || !ok {
		return false, err
	}
	return true, s.st.ResetMFAFailures(ctx, userID)
}

// checkSecondFactor aceita um código TOTP ou um código de recuperação.
func (s *Server) checkSecondFactor(ctx context.Context, userID, input string) (ok, recovery bool, err error) {
	code := strings.TrimSpace(input)
	if auth.IsTOTPFormat(code) {
		ok, err = s.checkTOTP(ctx, userID, code)
		return ok, false, err
	}
	if h, valid := s.mfa.RecoveryHash(code); valid {
		if err := s.st.ReserveMFAGuess(ctx, userID); err != nil {
			return false, false, err
		}
		if ok, err = s.st.UseRecoveryCode(ctx, userID, h); err != nil || !ok {
			return false, false, err
		}
		return true, true, s.st.ResetMFAFailures(ctx, userID)
	}
	return false, false, nil
}

// ---------- login: segunda etapa ----------

func (s *Server) loginMFAForm(w http.ResponseWriter, r *http.Request) {
	if sessionFrom(r) != nil {
		http.Redirect(w, r, "/users", http.StatusSeeOther)
		return
	}
	c, err := r.Cookie(mfaCookieName)
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if _, err := s.st.MFAChallengeUser(r.Context(), c.Value); err != nil {
		clearMFACookie(w)
		http.Redirect(w, r, "/login?msg=mfa_expired", http.StatusSeeOther)
		return
	}
	s.render(w, "login_mfa", http.StatusOK, s.newPage(r, "Verificação em duas etapas"))
}

// loginMFA: limites contra adivinhação do código, que só é tentada por
// quem já acertou a senha. Todos RESERVAM a tentativa antes de conferir,
// então requisições paralelas não multiplicam os chutes:
//   - volume por IP (limLoginIP);
//   - 5 tentativas por desafio (depois volta para a senha);
//   - 5 tentativas por usuário em 15 min, somando desafios;
//   - teto persistente de store.MaxMFAFailures erros seguidos (trava o MFA
//     até um admin resetar);
//   - cada erro conta no bloqueio da conta no banco.
func (s *Server) loginMFA(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ip := s.clientIP(r)
	if !s.limLoginIP.Allow(s.rateKey(r)) {
		s.tooMany(w, r)
		return
	}
	c, err := r.Cookie(mfaCookieName)
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	userID, last, err := s.st.ReserveMFAAttempt(ctx, c.Value)
	if errors.Is(err, store.ErrNotFound) {
		clearMFACookie(w)
		http.Redirect(w, r, "/login?msg=mfa_expired", http.StatusSeeOther)
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	endChallenge := func() {
		_ = s.st.DeleteMFAChallenge(ctx, c.Value)
		clearMFACookie(w)
	}
	if !s.failMFA.Allow(userID) {
		endChallenge()
		s.tooMany(w, r)
		return
	}
	u, err := s.st.UserByID(ctx, userID)
	if err != nil {
		endChallenge()
		http.Redirect(w, r, "/login?msg=mfa_expired", http.StatusSeeOther)
		return
	}
	// A conta pode ter sido desativada ou bloqueada depois da senha.
	if !u.Enabled || !u.MFAEnabled || u.Locked(time.Now()) {
		endChallenge()
		s.audit(ctx, nil, "login_mfa", &u.ID, ip, "fail")
		p := s.newPage(r, "Entrar")
		p.Error = loginFailMsg
		s.render(w, "login", http.StatusUnauthorized, p)
		return
	}

	ok, recovery, err := s.checkSecondFactor(ctx, u.ID, r.PostFormValue("code"))
	if errors.Is(err, store.ErrMFALocked) {
		endChallenge()
		s.audit(ctx, nil, "login_mfa", &u.ID, ip, "mfa_locked")
		s.log.Warn("mfa travado por excesso de erros", "user", u.ID)
		p := s.newPage(r, "Entrar")
		p.Error = "Verificação em duas etapas bloqueada por excesso de tentativas. Peça a um administrador para resetar o seu MFA."
		s.render(w, "login", http.StatusForbidden, p)
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	if !ok {
		if err := s.st.RecordLoginFailure(ctx, u.ID); err != nil {
			s.log.Error("record failure", "err", err)
		}
		s.audit(ctx, nil, "login_mfa", &u.ID, ip, "fail")
		if last {
			endChallenge()
			http.Redirect(w, r, "/login?msg=mfa_expired", http.StatusSeeOther)
			return
		}
		p := s.newPage(r, "Verificação em duas etapas")
		p.Error = "Código inválido ou já usado."
		s.render(w, "login_mfa", http.StatusUnauthorized, p)
		return
	}

	endChallenge()
	s.failMFA.Reset(u.ID)
	if recovery {
		s.audit(ctx, &u.ID, "mfa_recovery_code_used", &u.ID, ip, "ok")
	}
	s.startSession(w, r, u, s.rateKey(r)+"|"+u.Email)
}

// ---------- cadastro e gestão do próprio MFA ----------

func (s *Server) mfaStatus(r *http.Request) (*page, error) {
	u := sessionFrom(r).User
	p := s.newPage(r, "Verificação em duas etapas")
	p.MFA = &mfaView{Enabled: u.MFAEnabled, Required: u.HasAdminRole()}
	if u.MFAEnabled {
		n, err := s.st.RecoveryCodesLeft(r.Context(), u.ID)
		if err != nil {
			return nil, err
		}
		p.MFA.CodesLeft = n
	}
	return p, nil
}

func (s *Server) mfaPage(w http.ResponseWriter, r *http.Request) {
	p, err := s.mfaStatus(r)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.render(w, "mfa", http.StatusOK, p)
}

func (s *Server) mfaPageError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	p, err := s.mfaStatus(r)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	p.Msg = ""
	p.Error = msg
	s.render(w, "mfa", status, p)
}

// mfaSetup (POST, exige senha): gera um segredo novo e mostra o QR code.
// O segredo fica pendente no banco até ser confirmado com um código.
func (s *Server) mfaSetup(w http.ResponseWriter, r *http.Request) {
	u := sessionFrom(r).User
	if u.MFAEnabled {
		http.Redirect(w, r, "/mfa", http.StatusSeeOther)
		return
	}
	if !s.reauth(w, r, false, u.ID, func(status int, msg string) { s.mfaPageError(w, r, status, msg) }) {
		return
	}
	secret, err := s.mfa.NewSecret()
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	sealed, err := s.mfa.Seal(u.ID, secret)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	if err := s.st.SetMFAPending(r.Context(), u.ID, sealed); err != nil {
		s.internalError(w, r, err)
		return
	}
	s.renderSetup(w, r, http.StatusOK, secret, "")
}

func (s *Server) renderSetup(w http.ResponseWriter, r *http.Request, status int, secret []byte, errMsg string) {
	u := sessionFrom(r).User
	p := s.newPage(r, "Configurar verificação em duas etapas")
	p.Msg = ""
	p.Error = errMsg
	p.MFA = &mfaView{Setup: true, Required: u.HasAdminRole(), Secret: auth.EncodeSecret(secret)}
	s.render(w, "mfa", status, p)
}

// mfaQR devolve o QR code do segredo PENDENTE do próprio usuário.
func (s *Server) mfaQR(w http.ResponseWriter, r *http.Request) {
	u := sessionFrom(r).User
	sealed, err := s.st.MFAPending(r.Context(), u.ID)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	secret, err := s.mfa.Open(u.ID, sealed)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	code, err := qr.Encode(auth.OTPAuthURI(mfaIssuer, u.Email, secret), qr.M)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	code.Scale = 6
	w.Header().Set("Content-Type", "image/png")
	_, _ = w.Write(code.PNG())
}

// mfaConfirm: o usuário digita o código do app. Se conferir, o MFA é ativado,
// os códigos de recuperação são gerados (mostrados uma única vez) e as
// outras sessões do usuário são encerradas.
func (s *Server) mfaConfirm(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u := sessionFrom(r).User
	if u.MFAEnabled {
		http.Redirect(w, r, "/mfa", http.StatusSeeOther)
		return
	}
	sealed, err := s.st.MFAPending(ctx, u.ID)
	if errors.Is(err, store.ErrNotFound) {
		s.mfaPageError(w, r, http.StatusBadRequest, "A configuração expirou. Comece de novo.")
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	secret, err := s.mfa.Open(u.ID, sealed)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	step, ok := auth.VerifyTOTP(secret, strings.TrimSpace(r.PostFormValue("code")), s.now(), 0)
	if !ok {
		s.renderSetup(w, r, http.StatusBadRequest, secret, "Código inválido. Confira o horário do celular e tente de novo.")
		return
	}
	codes, hashes, err := s.mfa.NewRecoveryCodes()
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	c, _ := r.Cookie(cookieName) // requireAuth garante que existe
	err = s.st.EnableMFA(ctx, u.ID, sealed, step, hashes, c.Value, s.clientIP(r))
	if errors.Is(err, store.ErrMFAState) {
		s.mfaPageError(w, r, http.StatusConflict, "A configuração mudou ou expirou. Comece de novo.")
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	p := s.newPage(r, "Verificação em duas etapas ativada")
	p.Msg = "Verificação em duas etapas ativada."
	p.MFA = &mfaView{Enabled: true, Required: u.HasAdminRole(), Codes: codes}
	s.render(w, "mfa", http.StatusOK, p)
}

// mfaDisable: só USER, com senha + código. Para ADMIN o MFA é obrigatório.
func (s *Server) mfaDisable(w http.ResponseWriter, r *http.Request) {
	u := sessionFrom(r).User
	if u.HasAdminRole() {
		s.mfaPageError(w, r, http.StatusForbidden, "Administradores não podem desativar o MFA.")
		return
	}
	if !u.MFAEnabled {
		http.Redirect(w, r, "/mfa", http.StatusSeeOther)
		return
	}
	if !s.reauth(w, r, true, u.ID, func(status int, msg string) { s.mfaPageError(w, r, status, msg) }) {
		return
	}
	c, _ := r.Cookie(cookieName)
	err := s.st.DisableOwnMFA(r.Context(), u.ID, c.Value, s.clientIP(r))
	switch {
	case errors.Is(err, store.ErrForbidden):
		s.mfaPageError(w, r, http.StatusForbidden, "Administradores não podem desativar o MFA.")
	case errors.Is(err, store.ErrMFAState):
		http.Redirect(w, r, "/mfa", http.StatusSeeOther)
	case err != nil:
		s.internalError(w, r, err)
	default:
		http.Redirect(w, r, "/mfa?msg=mfa_disabled", http.StatusSeeOther)
	}
}

// resetUserMFA (admin): remove o MFA de outro usuário, com step-up.
func (s *Server) resetUserMFA(w http.ResponseWriter, r *http.Request) {
	t := s.loadTarget(w, r)
	if t == nil || !s.stepUp(w, r, t) {
		return
	}
	actor := sessionFrom(r).User
	if err := s.st.AdminResetMFA(r.Context(), actor.ID, t.ID, s.clientIP(r)); err != nil {
		s.adminStoreError(w, r, t, err)
		return
	}
	http.Redirect(w, r, "/users?msg=mfa_reset", http.StatusSeeOther)
}
