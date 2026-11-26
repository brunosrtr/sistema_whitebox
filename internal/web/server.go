// Package web contém o servidor HTTP, middlewares de segurança e handlers.
package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"errors"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"path"
	"strings"
	"time"

	"sistema-seguro/internal/auth"
	"sistema-seguro/internal/config"
	"sistema-seguro/internal/ratelimit"
	"sistema-seguro/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

const (
	cookieName = "__Host-sid" // prefixo __Host- obriga Secure, Path=/ e sem Domain
	maxBody    = 16 << 10
)

type Server struct {
	cfg    *config.Config
	st     *store.Store
	hasher *auth.Hasher
	mfa    *auth.MFA
	log    *slog.Logger
	tpl    map[string]*template.Template
	// now é o relógio do TOTP (substituível nos testes).
	now func() time.Time

	// Limites de volume (todas as tentativas contam).
	limGlobal   *ratelimit.Limiter
	limLoginIP  *ratelimit.Limiter
	limRegister *ratelimit.Limiter

	// Limites de FALHAS. Só erros de senha contam, então o uso legítimo
	// nunca é bloqueado.
	// failIPAcct é por IP+conta: quem erra a senha bloqueia só a si mesmo
	// para aquela conta, sem travar a vítima (anti DoS de conta).
	failIPAcct *ratelimit.Limiter
	// failStepUp é por usuário: ao atingir o limite, a sessão é encerrada.
	failStepUp *ratelimit.Limiter
	// failMFA é por usuário: erros de código no login, somando desafios.
	failMFA *ratelimit.Limiter
}

func New(cfg *config.Config, st *store.Store, h *auth.Hasher, log *slog.Logger) (*Server, error) {
	s := &Server{
		cfg: cfg, st: st, hasher: h, log: log, now: time.Now,
		tpl:         map[string]*template.Template{},
		limGlobal:   ratelimit.New(300, time.Minute),
		limLoginIP:  ratelimit.New(20, time.Minute),
		limRegister: ratelimit.New(10, time.Hour),
		failIPAcct:  ratelimit.New(5, 15*time.Minute),
		failStepUp:  ratelimit.New(5, 15*time.Minute),
		failMFA:     ratelimit.New(5, 15*time.Minute),
	}
	var err error
	if s.mfa, err = auth.NewMFA(cfg.Pepper); err != nil {
		return nil, err
	}
	for _, p := range []string{"login", "login_mfa", "register", "users", "edit", "mfa", "error"} {
		t, err := template.ParseFS(templateFS, "templates/base.html", "templates/"+p+".html")
		if err != nil {
			return nil, err
		}
		s.tpl[p] = t
	}
	return s, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	static, _ := fs.Sub(staticFS, "static")
	fileServer := http.StripPrefix("/static/", http.FileServerFS(static))
	mux.Handle("GET /static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") { // sem listagem de diretório
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=3600")
		fileServer.ServeHTTP(w, r)
	}))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })

	mux.HandleFunc("GET /{$}", s.home)
	mux.HandleFunc("GET /login", s.loginForm)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("GET /login/mfa", s.loginMFAForm)
	mux.HandleFunc("POST /login/mfa", s.loginMFA)
	mux.HandleFunc("GET /register", s.registerForm)
	mux.HandleFunc("POST /register", s.register)
	mux.Handle("POST /logout", s.requireAuth(s.logout))
	mux.Handle("GET /users", s.requireAuth(s.listUsers))

	// Verificação em duas etapas do próprio usuário.
	mux.Handle("GET /mfa", s.requireAuth(s.mfaPage))
	mux.Handle("POST /mfa/setup", s.requireAuth(s.mfaSetup))
	mux.Handle("GET /mfa/qr.png", s.requireAuth(s.mfaQR))
	mux.Handle("POST /mfa/confirm", s.requireAuth(s.mfaConfirm))
	mux.Handle("POST /mfa/disable", s.requireAuth(s.mfaDisable))

	// Rotas administrativas: cada uma envolta em requireAdmin, e além disso
	// adminGate barra qualquer /admin* antes do roteamento, e o store
	// revalida a role no banco.
	mux.Handle("GET /admin/users/{id}", s.requireAdmin(s.editUserForm))
	mux.Handle("POST /admin/users/{id}", s.requireAdmin(s.updateUser))
	mux.Handle("POST /admin/users/{id}/delete", s.requireAdmin(s.deleteUser))
	mux.Handle("POST /admin/users/{id}/reset-mfa", s.requireAdmin(s.resetUserMFA))

	var h http.Handler = mux
	h = s.adminGate(h)
	h = s.loadSession(h)
	h = s.checkOrigin(h)
	h = s.rateLimitGlobal(h)
	h = s.limitBody(h)
	h = s.checkHost(h)
	h = s.securityHeaders(h)
	h = s.logRequests(h)
	h = s.recoverPanic(h)
	return h
}

// ---------- contexto ----------

type ctxKey int

const sessionKey ctxKey = 1

func sessionFrom(r *http.Request) *store.Session {
	sess, _ := r.Context().Value(sessionKey).(*store.Session)
	return sess
}

// ---------- middlewares ----------

func (s *Server) recoverPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				s.log.Error("panic", "err", v, "path", r.URL.Path)
				http.Error(w, "Erro interno", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(c int) { w.status = c; w.ResponseWriter.WriteHeader(c) }

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		rid := hex.EncodeToString(b)
		sw := &statusWriter{ResponseWriter: w, status: 200}
		sw.Header().Set("X-Request-Id", rid)
		next.ServeHTTP(sw, r)
		// Nunca loga query string, corpo ou cookies (podem conter segredos).
		s.log.Info("http", "rid", rid, "method", r.Method, "path", r.URL.Path, "status", sw.status,
			"ms", time.Since(start).Milliseconds(), "ip", s.clientIP(r))
	})
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; require-trusted-types-for 'script'; trusted-types 'none'")
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// checkHost rejeita Host inesperado (host header injection, DNS rebinding).
func (s *Server) checkHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Host, s.cfg.OriginHost) {
			http.Error(w, "Host inválido", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) rateLimitGlobal(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.limGlobal.Allow(s.rateKey(r)) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "Muitas requisições", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// checkOrigin: toda requisição que muda estado precisa vir da nossa origem.
// Cobre CSRF inclusive em login/cadastro (login CSRF), onde ainda não há
// sessão. Métodos fora de GET/HEAD/POST são recusados.
func (s *Server) checkOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
		case http.MethodPost:
			if r.Header.Get("Origin") != s.cfg.Origin {
				s.renderError(w, r, http.StatusForbidden, "Origem da requisição inválida.")
				return
			}
			if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" {
				s.renderError(w, r, http.StatusForbidden, "Origem da requisição inválida.")
				return
			}
		default:
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Método não permitido", http.StatusMethodNotAllowed)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) loadSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(cookieName)
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		sess, err := s.st.SessionByToken(r.Context(), c.Value)
		if err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				s.log.Error("session lookup", "err", err)
			}
			clearCookie(w)
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionKey, sess)))
	})
}

// adminGate: deny-by-default para qualquer caminho que normalize para /admin*.
func (s *Server) adminGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.ToLower(path.Clean("/" + r.URL.Path))
		if p == "/admin" || strings.HasPrefix(p, "/admin/") {
			if sess := sessionFrom(r); sess == nil || !sess.User.IsAdmin() {
				s.denyAdmin(w, r)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// requireAuth exige sessão e, em POST, valida o token CSRF da sessão.
func (s *Server) requireAuth(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess := sessionFrom(r)
		if sess == nil {
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
			s.renderError(w, r, http.StatusUnauthorized, "Sessão expirada. Entre novamente.")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			tok := r.PostFormValue("csrf")
			if subtle.ConstantTimeCompare([]byte(tok), []byte(sess.CSRF)) != 1 {
				s.renderError(w, r, http.StatusForbidden, "Token CSRF inválido.")
				return
			}
		}
		h(w, r)
	})
}

// requireAdmin exige admin EFETIVO (role ADMIN + MFA ativo).
func (s *Server) requireAdmin(h http.HandlerFunc) http.Handler {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if !sessionFrom(r).User.IsAdmin() {
			s.denyAdmin(w, r)
			return
		}
		h(w, r)
	})
}

// denyAdmin: para quem tem a role ADMIN mas ainda não ativou o MFA, uma
// navegação (GET) é levada ao cadastro do MFA. Qualquer outro caso, e
// qualquer POST, recebe 404 genérico.
func (s *Server) denyAdmin(w http.ResponseWriter, r *http.Request) {
	if sess := sessionFrom(r); sess != nil && sess.User.HasAdminRole() && !sess.User.MFAEnabled && r.Method == http.MethodGet {
		http.Redirect(w, r, "/mfa?msg=mfa_required", http.StatusSeeOther)
		return
	}
	s.renderError(w, r, http.StatusNotFound, "Página não encontrada.")
}

// ---------- utilitários ----------

func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if ip := net.ParseIP(strings.TrimSpace(r.Header.Get("X-Real-IP"))); ip != nil {
			return ip.String()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// rateKey é a chave dos limites por IP. IPv6 é agrupado por /64: um único
// cliente costuma controlar um /64 inteiro (2^64 endereços) e poderia usar
// um IP novo a cada tentativa. O audit log continua com o IP completo.
func (s *Server) rateKey(r *http.Request) string {
	raw := s.clientIP(r)
	ip := net.ParseIP(raw)
	if ip == nil {
		return raw
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

func setSessionCookie(w http.ResponseWriter, tok string) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: tok, Path: "/",
		MaxAge: int(store.SessionAbsolute.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

func clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}
