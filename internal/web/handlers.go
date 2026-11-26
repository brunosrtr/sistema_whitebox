package web

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"sistema-seguro/internal/auth"
	"sistema-seguro/internal/store"
)

const pageSize = 20

// Mensagens vêm de um mapa fixo: o parâmetro ?msg= nunca é refletido.
var messages = map[string]string{
	"registered":   "Se os dados forem válidos, a conta foi criada. Faça login.",
	"loggedout":    "Você saiu do sistema.",
	"updated":      "Usuário atualizado.",
	"deleted":      "Usuário excluído.",
	"reauth":       "Sua sessão foi encerrada por segurança. Entre novamente.",
	"mfa_required": "Administradores precisam ativar a verificação em duas etapas (MFA) antes de acessar a administração.",
	"mfa_expired":  "A verificação expirou ou teve tentativas demais. Entre com sua senha novamente.",
	"mfa_disabled": "Verificação em duas etapas desativada.",
	"mfa_reset":    "MFA do usuário removido. Ele precisará configurar de novo.",
}

const loginFailMsg = "E-mail ou senha inválidos, ou conta temporariamente bloqueada."

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ---------- view models ----------
// Os templates só recebem estes tipos, nunca store.User: assim o hash da
// senha (e qualquer campo novo do banco) não chega à camada de apresentação.

type viewer struct {
	Name string
	// IsAdmin: privilégio efetivo (role ADMIN + MFA). AdminRole: tem a role,
	// mesmo sem MFA (usado só para o selo e para pedir o cadastro do MFA).
	IsAdmin, AdminRole bool
}

type targetView struct {
	ID, Name, Email, Role string
	Enabled, MFA          bool
}

func toTarget(u *store.User) *targetView {
	return &targetView{ID: u.ID, Name: u.Name, Email: u.Email, Role: u.Role, Enabled: u.Enabled, MFA: u.MFAEnabled}
}

type userRow struct {
	ID, Name, Email, Role, Created string
	Enabled, MFA                   bool
}

type mfaView struct {
	Enabled, Required, Setup bool
	Secret                   string   // só durante a configuração
	Codes                    []string // códigos de recuperação: mostrados uma única vez
	CodesLeft                int
}

type page struct {
	Title, CSRF, Error, Msg string
	User                    *viewer
	Form                    map[string]string
	Users                   []userRow
	Target                  *targetView
	MFA                     *mfaView
	Page, Pages, Prev, Next int
}

func (s *Server) newPage(r *http.Request, title string) *page {
	p := &page{Title: title, Msg: messages[r.URL.Query().Get("msg")], Form: map[string]string{}}
	if sess := sessionFrom(r); sess != nil {
		p.User = &viewer{Name: sess.User.Name, IsAdmin: sess.User.IsAdmin(), AdminRole: sess.User.HasAdminRole()}
		p.CSRF = sess.CSRF
	}
	return p
}

// ---------- respostas ----------

func (s *Server) render(w http.ResponseWriter, name string, status int, p *page) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.tpl[name].ExecuteTemplate(w, "base", p); err != nil {
		s.log.Error("template", "name", name, "err", err)
	}
}

func (s *Server) renderError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	p := s.newPage(r, "Erro")
	p.Msg = ""
	p.Error = msg
	s.render(w, "error", status, p)
}

func (s *Server) internalError(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Error("internal", "path", r.URL.Path, "err", err)
	s.renderError(w, r, http.StatusInternalServerError, "Erro interno. Tente novamente.")
}

func (s *Server) tooMany(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", "60")
	s.renderError(w, r, http.StatusTooManyRequests, "Muitas tentativas. Aguarde e tente novamente.")
}

// busy: sobrecarga do hash de senha. Nunca conta como falha de login.
func (s *Server) busy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", "5")
	s.renderError(w, r, http.StatusServiceUnavailable, "Servidor ocupado. Tente novamente em instantes.")
}

func (s *Server) audit(ctx context.Context, actor *string, action string, target *string, ip, result string) {
	if err := s.st.Audit(ctx, actor, action, target, ip, result); err != nil {
		s.log.Error("audit", "err", err)
	}
	s.log.Info("audit", "action", action, "result", result, "ip", ip)
}

// killSession encerra a sessão atual no servidor e apaga o cookie.
func (s *Server) killSession(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		if err := s.st.DeleteSession(r.Context(), c.Value); err != nil {
			s.log.Error("delete session", "err", err)
		}
	}
	clearCookie(w)
}

// ---------- públicas ----------

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	if sessionFrom(r) != nil {
		http.Redirect(w, r, "/users", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) loginForm(w http.ResponseWriter, r *http.Request) {
	if sessionFrom(r) != nil {
		http.Redirect(w, r, "/users", http.StatusSeeOther)
		return
	}
	s.render(w, "login", http.StatusOK, s.newPage(r, "Entrar"))
}

// login aplica três camadas contra adivinhação de senha:
//  1. limGlobal/limLoginIP: volume por IP (IPv6 agrupado por /64);
//  2. failIPAcct: 5 tentativas por IP+conta em 15 min, zeradas no login
//     certo. Quem erra se bloqueia só para aquela conta, e a vítima
//     continua entrando de outro IP. A tentativa é RESERVADA antes do
//     Argon2: requisições paralelas não passam do limite;
//  3. bloqueio no banco após store.MaxFailedLogins falhas, contra ataque
//     distribuído (muitos IPs na mesma conta).
//
// Todos os caminhos de falha custam o mesmo: um Argon2 e um UPDATE.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ip := s.clientIP(r)
	if !s.limLoginIP.Allow(s.rateKey(r)) {
		s.tooMany(w, r)
		return
	}
	rawEmail := r.PostFormValue("email")
	pw := r.PostFormValue("password")

	fail := func(userID string, target *string) {
		// Conta a falha no banco (ou faz um UPDATE sem efeito, para o tempo
		// de resposta não revelar se o e-mail existe).
		if err := s.st.RecordLoginFailure(ctx, userID); err != nil {
			s.log.Error("record failure", "err", err)
		}
		s.audit(ctx, nil, "login", target, ip, "fail")
		p := s.newPage(r, "Entrar")
		p.Error = loginFailMsg
		p.Form["email"] = rawEmail
		s.render(w, "login", http.StatusUnauthorized, p)
	}

	email, err := auth.NormalizeEmail(rawEmail)
	if err != nil || len(pw) > auth.MaxPasswordBytes {
		if err := s.hasher.VerifyDummy(ctx, pw); err != nil {
			s.busy(w, r)
			return
		}
		fail(store.NoUserID, nil)
		return
	}
	key := s.rateKey(r) + "|" + email
	if !s.failIPAcct.Allow(key) { // reserva antes de conferir
		s.tooMany(w, r)
		return
	}

	u, err := s.st.UserByEmail(ctx, email)
	if errors.Is(err, store.ErrNotFound) {
		if err := s.hasher.VerifyDummy(ctx, pw); err != nil {
			s.busy(w, r)
			return
		}
		fail(store.NoUserID, nil)
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}

	ok, err := s.hasher.Verify(ctx, pw, u.PasswordHash)
	if errors.Is(err, auth.ErrBusy) {
		s.busy(w, r) // sobrecarga não é senha errada: não conta falha
		return
	}
	if err != nil {
		s.log.Error("verify", "err", err) // hash corrompido no banco
		ok = false
	}
	locked := u.Locked(time.Now())
	if !ok || locked || !u.Enabled {
		countID := u.ID
		if ok || locked {
			// Senha certa em conta bloqueada/desativada, ou conta já
			// bloqueada: não estende o bloqueio, mas mantém o mesmo custo.
			countID = store.NoUserID
		}
		fail(countID, &u.ID)
		return
	}

	if u.MFAEnabled {
		// Senha certa, mas ainda falta o segundo fator. Nada é zerado aqui
		// (nem o contador de falhas): só depois do código correto. Assim,
		// acertar a senha de novo não "limpa" as tentativas de código.
		tok, err := s.st.CreateMFAChallenge(ctx, u.ID)
		if err != nil {
			s.internalError(w, r, err)
			return
		}
		setMFACookie(w, tok)
		s.audit(ctx, &u.ID, "login_password", &u.ID, ip, "ok")
		http.Redirect(w, r, "/login/mfa", http.StatusSeeOther)
		return
	}
	s.startSession(w, r, u, key)
}

// startSession conclui o login: zera os contadores de falha, troca a
// sessão (anti session fixation) e redireciona.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u *store.User, failKey string) {
	ctx := r.Context()
	if err := s.st.RecordLoginSuccess(ctx, u.ID); err != nil {
		s.internalError(w, r, err)
		return
	}
	s.failIPAcct.Reset(failKey)
	if c, err := r.Cookie(cookieName); err == nil {
		_ = s.st.DeleteSession(ctx, c.Value)
	}
	tok, err := s.st.CreateSession(ctx, u.ID)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	setSessionCookie(w, tok)
	s.audit(ctx, &u.ID, "login", &u.ID, s.clientIP(r), "ok")
	dest := "/users"
	if u.HasAdminRole() && !u.MFAEnabled {
		dest = "/mfa?msg=mfa_required"
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func (s *Server) registerForm(w http.ResponseWriter, r *http.Request) {
	if sessionFrom(r) != nil {
		http.Redirect(w, r, "/users", http.StatusSeeOther)
		return
	}
	s.render(w, "register", http.StatusOK, s.newPage(r, "Cadastrar"))
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ip := s.clientIP(r)
	if !s.limRegister.Allow(s.rateKey(r)) {
		s.tooMany(w, r)
		return
	}
	// Só estes campos são lidos. Qualquer "role" enviado é ignorado.
	rawName, rawEmail := r.PostFormValue("name"), r.PostFormValue("email")
	pw, confirm := r.PostFormValue("password"), r.PostFormValue("confirm")

	showErr := func(err error) {
		p := s.newPage(r, "Cadastrar")
		p.Error = err.Error()
		p.Form["name"], p.Form["email"] = rawName, rawEmail
		s.render(w, "register", http.StatusBadRequest, p)
	}
	name, err := auth.ValidateName(rawName)
	if err != nil {
		showErr(err)
		return
	}
	email, err := auth.NormalizeEmail(rawEmail)
	if err != nil {
		showErr(err)
		return
	}
	if err := auth.ValidatePassword(pw, email, name); err != nil {
		showErr(err)
		return
	}
	if pw != confirm {
		showErr(auth.ErrPwMatch)
		return
	}
	hash, err := s.hasher.Hash(ctx, pw)
	if errors.Is(err, auth.ErrBusy) {
		s.busy(w, r)
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	created, err := s.st.CreateUser(ctx, email, name, hash)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	result := "ok"
	if !created {
		result = "duplicate"
	}
	s.audit(ctx, nil, "register", nil, ip, result)
	// Mesma resposta para e-mail novo ou existente (anti enumeração).
	http.Redirect(w, r, "/login?msg=registered", http.StatusSeeOther)
}

// ---------- autenticadas ----------

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	u := sessionFrom(r).User
	s.killSession(w, r)
	// Pede ao navegador para apagar cache e armazenamento desta origem.
	w.Header().Set("Clear-Site-Data", `"cache", "cookies", "storage"`)
	s.audit(r.Context(), &u.ID, "logout", &u.ID, s.clientIP(r), "ok")
	http.Redirect(w, r, "/login?msg=loggedout", http.StatusSeeOther)
}

func maskEmail(e string) string {
	local, domain, ok := strings.Cut(e, "@")
	if !ok || local == "" {
		return "***"
	}
	return local[:1] + "***@" + domain
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil || n < 1 {
		n = 1
	}
	if n > 10000 {
		n = 10000
	}
	users, total, err := s.st.ListUsers(r.Context(), pageSize, (n-1)*pageSize)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	p := s.newPage(r, "Usuários")
	admin := sessionFrom(r).User.IsAdmin()
	for _, u := range users {
		row := userRow{Name: u.Name, Email: maskEmail(u.Email)}
		if admin { // usuário comum não vê ID, e-mail completo, role nem status
			row.ID, row.Email, row.Role, row.Enabled, row.MFA = u.ID, u.Email, u.Role, u.Enabled, u.MFAEnabled
			row.Created = u.CreatedAt.Format("02/01/2006 15:04")
		}
		p.Users = append(p.Users, row)
	}
	p.Page = n
	p.Pages = max(1, (total+pageSize-1)/pageSize)
	if n > 1 {
		p.Prev = n - 1
	}
	if n < p.Pages {
		p.Next = n + 1
	}
	s.render(w, "users", http.StatusOK, p)
}

// ---------- admin ----------

func targetID(r *http.Request) (string, bool) {
	id := strings.ToLower(r.PathValue("id"))
	return id, uuidRe.MatchString(id)
}

func (s *Server) editUserForm(w http.ResponseWriter, r *http.Request) {
	t := s.loadTarget(w, r)
	if t == nil {
		return
	}
	p := s.newPage(r, "Editar usuário")
	p.Target = toTarget(t)
	s.render(w, "edit", http.StatusOK, p)
}

// reauth confirma que quem está na sessão é o dono da conta: sempre a
// senha e, com withCode, também um código MFA novo (consumido, não serve de
// novo). Uma sessão sequestrada (ou um XSS) sozinha não basta.
// Só falhas contam; ao atingir o limite a sessão é encerrada, para quem
// roubou o cookie não continuar chutando. A mensagem de erro é a mesma para
// senha ou código errado. onFail desenha a resposta de erro da tela.
func (s *Server) reauth(w http.ResponseWriter, r *http.Request, withCode bool, target string, onFail func(status int, msg string)) bool {
	ctx := r.Context()
	actor := sessionFrom(r).User
	ip := s.clientIP(r)
	// Reserva antes de conferir: com a sessão roubada, um atacante poderia
	// disparar dezenas de chutes em paralelo antes do primeiro erro contar.
	if !s.failStepUp.Allow(actor.ID) {
		s.tooMany(w, r)
		return false
	}
	pw := r.PostFormValue("current_password")
	ok := false
	if len(pw) <= auth.MaxPasswordBytes {
		var err error
		ok, err = s.hasher.Verify(ctx, pw, actor.PasswordHash)
		if errors.Is(err, auth.ErrBusy) {
			s.busy(w, r)
			return false
		}
		if err != nil {
			s.log.Error("reauth verify", "err", err)
			ok = false
		}
	}
	// O código só é conferido (e consumido) se a senha estiver certa.
	if ok && withCode {
		var err error
		ok, err = s.checkTOTP(ctx, actor.ID, strings.TrimSpace(r.PostFormValue("current_code")))
		if errors.Is(err, store.ErrMFALocked) {
			s.audit(ctx, &actor.ID, "reauth", &target, ip, "mfa_locked")
			onFail(http.StatusForbidden, "Verificação em duas etapas bloqueada por excesso de tentativas. Peça a outro administrador para resetar o seu MFA.")
			return false
		}
		if err != nil {
			s.internalError(w, r, err)
			return false
		}
	}
	if !ok {
		s.audit(ctx, &actor.ID, "reauth", &target, ip, "fail")
		if s.failStepUp.Blocked(actor.ID) {
			s.audit(ctx, &actor.ID, "reauth_lockout", &actor.ID, ip, "session_killed")
			s.killSession(w, r)
			http.Redirect(w, r, "/login?msg=reauth", http.StatusSeeOther)
			return false
		}
		msg := "Senha de confirmação incorreta."
		if withCode {
			msg = "Senha ou código MFA de confirmação incorreto (cada código só vale uma vez)."
		}
		onFail(http.StatusForbidden, msg)
		return false
	}
	s.failStepUp.Reset(actor.ID)
	return true
}

// stepUp: operações administrativas exigem senha + código MFA.
func (s *Server) stepUp(w http.ResponseWriter, r *http.Request, target *store.User) bool {
	return s.reauth(w, r, true, target.ID, func(status int, msg string) {
		s.editError(w, r, target, status, msg)
	})
}

func (s *Server) editError(w http.ResponseWriter, r *http.Request, target *store.User, status int, msg string) {
	p := s.newPage(r, "Editar usuário")
	p.Msg = ""
	p.Target = toTarget(target)
	p.Error = msg
	s.render(w, "edit", status, p)
}

func (s *Server) loadTarget(w http.ResponseWriter, r *http.Request) *store.User {
	id, ok := targetID(r)
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Página não encontrada.")
		return nil
	}
	t, err := s.st.UserByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Página não encontrada.")
		return nil
	}
	if err != nil {
		s.internalError(w, r, err)
		return nil
	}
	return t
}

func (s *Server) adminStoreError(w http.ResponseWriter, r *http.Request, t *store.User, err error) {
	switch {
	case errors.Is(err, store.ErrSelf), errors.Is(err, store.ErrLastAdmin), errors.Is(err, store.ErrConflict):
		s.editError(w, r, t, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrForbidden), errors.Is(err, store.ErrNotFound):
		s.renderError(w, r, http.StatusNotFound, "Página não encontrada.")
	default:
		s.internalError(w, r, err)
	}
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	t := s.loadTarget(w, r)
	if t == nil || !s.stepUp(w, r, t) {
		return
	}
	actor := sessionFrom(r).User
	name, err := auth.ValidateName(r.PostFormValue("name"))
	if err != nil {
		s.editError(w, r, t, http.StatusBadRequest, err.Error())
		return
	}
	email, err := auth.NormalizeEmail(r.PostFormValue("email"))
	if err != nil {
		s.editError(w, r, t, http.StatusBadRequest, err.Error())
		return
	}
	role := r.PostFormValue("role")
	if role != store.RoleUser && role != store.RoleAdmin {
		s.editError(w, r, t, http.StatusBadRequest, "Role inválida.")
		return
	}
	up := store.UserUpdate{Name: name, Email: email, Role: role, Enabled: r.PostFormValue("enabled") == "on"}
	if err := s.st.AdminUpdateUser(r.Context(), actor.ID, t.ID, s.clientIP(r), up); err != nil {
		s.adminStoreError(w, r, t, err)
		return
	}
	http.Redirect(w, r, "/users?msg=updated", http.StatusSeeOther)
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	t := s.loadTarget(w, r)
	if t == nil || !s.stepUp(w, r, t) {
		return
	}
	actor := sessionFrom(r).User
	if err := s.st.AdminDeleteUser(r.Context(), actor.ID, t.ID, s.clientIP(r)); err != nil {
		s.adminStoreError(w, r, t, err)
		return
	}
	http.Redirect(w, r, "/users?msg=deleted", http.StatusSeeOther)
}
