package web

// Testes de integração contra Postgres real. Rodam com:
//   TEST_DATABASE_URL=postgres://... go test ./internal/web/
// Sem a variável, são ignorados.

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"encoding/base32"

	"github.com/jackc/pgx/v5"

	"sistema-seguro/internal/auth"
	"sistema-seguro/internal/config"
	"sistema-seguro/internal/ratelimit"
	"sistema-seguro/internal/store"
)

const (
	adminEmail = "admin@teste.com"
	adminPass  = "senha do administrador de teste"
	userPass   = "cavalo bateria grampo correto 42"
)

// fakeClock é o relógio do TOTP nos testes. Cada código gerado avança 30 s,
// então cada um cai num passo novo (o anti replay recusaria o mesmo passo).
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) tick() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(30 * time.Second)
	return c.t
}

type env struct {
	t     *testing.T
	ts    *httptest.Server
	st    *store.Store
	srv   *Server
	https *http.Client // base, sem jar
	clock *fakeClock
}

func setupEnv(t *testing.T) *env {
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL não definido")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	// Recria o schema e o papel restrito, como no docker-compose.
	if _, err := conn.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;
		DO $$ BEGIN
			IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
				CREATE ROLE app_rw LOGIN PASSWORD 'app_rw_test' NOSUPERUSER NOCREATEDB NOCREATEROLE;
			END IF;
		END $$;`); err != nil {
		t.Fatal(err)
	}
	conn.Close(ctx)

	// Migração com o dono (superusuário de teste)...
	owner, err := store.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	owner.Close()

	// ...e o app roda com o papel restrito: qualquer GRANT faltando quebra
	// os testes, em vez de aparecer só em produção.
	appURL, _ := url.Parse(dbURL)
	appURL.User = url.UserPassword("app_rw", "app_rw_test")
	st, err := store.Open(ctx, appURL.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	pepper := []byte(strings.Repeat("k", 32))
	h, err := auth.NewHasher(pepper)
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := h.Hash(ctx, adminPass)
	if err := st.BootstrapAdmin(ctx, adminEmail, "Admin", hash); err != nil {
		t.Fatal(err)
	}

	e := &env{t: t, st: st, clock: &fakeClock{t: time.Now()}}
	cfg := &config.Config{Pepper: pepper}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	var handler http.Handler
	e.ts = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(e.ts.Close)
	u, _ := url.Parse(e.ts.URL)
	cfg.Origin, cfg.OriginHost = e.ts.URL, u.Host
	// Permite simular IPs diferentes com X-Real-IP (como o Caddy faria).
	cfg.TrustProxy = true
	e.srv, err = New(cfg, st, h, log)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.now = e.clock.Now
	// limites altos para não interferir nos testes funcionais
	e.srv.limGlobal = ratelimit.New(100000, time.Minute)
	e.srv.limLoginIP = ratelimit.New(100000, time.Minute)
	e.srv.limRegister = ratelimit.New(100000, time.Minute)
	handler = e.srv.Handler()
	e.https = e.ts.Client()
	return e
}

// client cria um "navegador" com cookie jar próprio e sem seguir redirects.
func (e *env) client() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{
		Transport:     e.https.Transport,
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (e *env) do(c *http.Client, method, path string, form url.Values, hdr map[string]string) (int, string, http.Header) {
	e.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, e.ts.URL+path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if method == http.MethodPost {
		req.Header.Set("Origin", e.ts.URL)
	}
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
		} else if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	res, err := c.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b), res.Header
}

// code gera o código TOTP do próximo passo de tempo.
func (e *env) code(secret []byte) string {
	return auth.TOTP(secret, auth.TimeStep(e.clock.tick()))
}

// login de conta sem MFA (admin sem MFA é levado ao cadastro do MFA).
func (e *env) login(email, pw string) *http.Client {
	e.t.Helper()
	c := e.client()
	code, _, h := e.do(c, "POST", "/login", url.Values{"email": {email}, "password": {pw}}, nil)
	if loc := h.Get("Location"); code != http.StatusSeeOther || (loc != "/users" && loc != "/mfa?msg=mfa_required") {
		e.t.Fatalf("login %s falhou: %d %s", email, code, loc)
	}
	return c
}

// loginMFA faz as duas etapas: senha e código.
func (e *env) loginMFA(email, pw string, secret []byte) *http.Client {
	e.t.Helper()
	c := e.client()
	code, _, h := e.do(c, "POST", "/login", url.Values{"email": {email}, "password": {pw}}, nil)
	if code != http.StatusSeeOther || h.Get("Location") != "/login/mfa" {
		e.t.Fatalf("login %s: esperava etapa de MFA, veio %d %s", email, code, h.Get("Location"))
	}
	code, _, h = e.do(c, "POST", "/login/mfa", url.Values{"code": {e.code(secret)}}, nil)
	if code != http.StatusSeeOther || h.Get("Location") != "/users" {
		e.t.Fatalf("MFA de %s falhou: %d %s", email, code, h.Get("Location"))
	}
	return c
}

var (
	secretRe   = regexp.MustCompile(`<code class="secret">([A-Z2-7 ]+)</code>`)
	recoveryRe = regexp.MustCompile(`<code>([0-9a-z]{5}-[0-9a-z]{5})</code>`)
	b32        = base32.StdEncoding.WithPadding(base32.NoPadding)
)

// enrollMFA cadastra o MFA pela interface e devolve o segredo e os códigos
// de recuperação, como um usuário real veria.
func (e *env) enrollMFA(c *http.Client, pw string) ([]byte, []string) {
	e.t.Helper()
	tok := e.csrf(c)
	code, body, _ := e.do(c, "POST", "/mfa/setup", url.Values{"csrf": {tok}, "current_password": {pw}}, nil)
	m := secretRe.FindStringSubmatch(body)
	if code != 200 || m == nil {
		e.t.Fatalf("setup do MFA: %d", code)
	}
	secret, err := b32.DecodeString(strings.ReplaceAll(m[1], " ", ""))
	if err != nil {
		e.t.Fatal(err)
	}
	code, png, h := e.do(c, "GET", "/mfa/qr.png", nil, nil)
	if code != 200 || h.Get("Content-Type") != "image/png" || !strings.HasPrefix(png, "\x89PNG") {
		e.t.Fatalf("QR code: %d %s", code, h.Get("Content-Type"))
	}
	code, body, _ = e.do(c, "POST", "/mfa/confirm", url.Values{"csrf": {tok}, "code": {e.code(secret)}}, nil)
	codes := []string{}
	for _, mm := range recoveryRe.FindAllStringSubmatch(body, -1) {
		codes = append(codes, mm[1])
	}
	if code != 200 || len(codes) != auth.RecoveryCodeCount {
		e.t.Fatalf("confirmação do MFA: %d, %d códigos", code, len(codes))
	}
	return secret, codes
}

// confirm acrescenta a reautenticação (senha + código) a um formulário.
func (e *env) confirm(f url.Values, pw string, secret []byte) url.Values {
	out := url.Values{}
	for k, v := range f {
		out[k] = v
	}
	out.Set("current_password", pw)
	if secret != nil {
		out.Set("current_code", e.code(secret))
	}
	return out
}

func (e *env) csrf(c *http.Client) string {
	e.t.Helper()
	_, body, _ := e.do(c, "GET", "/users", nil, nil)
	i := strings.Index(body, `name="csrf" value="`)
	if i < 0 {
		e.t.Fatal("token csrf não encontrado")
	}
	rest := body[i+len(`name="csrf" value="`):]
	return rest[:strings.IndexByte(rest, '"')]
}

func (e *env) userID(email string) string {
	u, err := e.st.UserByEmail(context.Background(), email)
	if err != nil {
		e.t.Fatal(err)
	}
	return u.ID
}

func (e *env) register(name, email string, extra url.Values) {
	e.t.Helper()
	f := url.Values{"name": {name}, "email": {email}, "password": {userPass}, "confirm": {userPass}}
	for k, v := range extra {
		f[k] = v
	}
	code, _, h := e.do(e.client(), "POST", "/register", f, nil)
	if code != http.StatusSeeOther || h.Get("Location") != "/login?msg=registered" {
		e.t.Fatalf("cadastro: %d %s", code, h.Get("Location"))
	}
}

func superConn(t *testing.T, ctx context.Context) *pgx.Conn {
	conn, err := pgx.Connect(ctx, os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestSecurity(t *testing.T) {
	e := setupEnv(t)
	ctx := context.Background()

	// --- cadastro ---
	e.register("Usuario", "user@teste.com", url.Values{"role": {"ADMIN"}, "enabled": {"on"}, "mfa_enabled": {"true"}})
	if u, _ := e.st.UserByEmail(ctx, "user@teste.com"); u.Role != store.RoleUser || u.MFAEnabled {
		t.Fatal("mass assignment: cadastro aceitou role/MFA")
	}
	// e-mail duplicado (com outra caixa) responde igual e não sobrescreve
	e.register("Outro", "USER@teste.com", nil)
	if u, _ := e.st.UserByEmail(ctx, "user@teste.com"); u.Name != "Usuario" {
		t.Fatal("cadastro duplicado alterou usuário existente")
	}
	e.register(`<script>alert(1)</script>`, "xss@teste.com", nil)

	userID := e.userID("user@teste.com")
	adminID := e.userID(adminEmail)
	anon := e.client()

	t.Run("enumeração no login", func(t *testing.T) {
		_, b1, _ := e.do(anon, "POST", "/login", url.Values{"email": {"naoexiste@teste.com"}, "password": {"x"}}, nil)
		_, b2, _ := e.do(anon, "POST", "/login", url.Values{"email": {"xss@teste.com"}, "password": {"errada"}}, nil)
		strip := func(s string) string {
			return strings.ReplaceAll(strings.ReplaceAll(s, "naoexiste@teste.com", ""), "xss@teste.com", "")
		}
		if strip(b1) != strip(b2) {
			t.Fatal("respostas diferentes para usuário inexistente e senha errada")
		}
	})

	t.Run("anônimo", func(t *testing.T) {
		if c, _, h := e.do(anon, "GET", "/users", nil, nil); c != 303 || h.Get("Location") != "/login" {
			t.Fatalf("GET /users anônimo: %d", c)
		}
		for _, p := range []string{"/admin/users/" + userID, "/admin", "/ADMIN/users/" + userID, "/admin/../admin/users/" + userID, "/mfa", "/mfa/qr.png"} {
			if c, _, _ := e.do(anon, "GET", p, nil, nil); c == 200 {
				t.Fatalf("GET %s anônimo: %d", p, c)
			}
		}
		if c, _, _ := e.do(anon, "POST", "/admin/users/"+userID+"/delete", url.Values{}, nil); c == 303 {
			t.Fatal("delete anônimo aceito")
		}
		if c, _, h := e.do(anon, "GET", "/login/mfa", nil, nil); c != 303 || h.Get("Location") != "/login" {
			t.Fatalf("GET /login/mfa sem desafio: %d", c)
		}
	})

	user := e.login("user@teste.com", userPass)
	userCSRF := e.csrf(user)

	t.Run("listagem de usuário comum esconde dados", func(t *testing.T) {
		_, body, h := e.do(user, "GET", "/users", nil, nil)
		if strings.Contains(body, adminEmail) || strings.Contains(body, adminID) || strings.Contains(body, "/admin/") {
			t.Fatal("USER vê dados administrativos")
		}
		if strings.Contains(body, "<script>alert(1)</script>") || !strings.Contains(body, "&lt;script&gt;") {
			t.Fatal("XSS não escapado")
		}
		for _, hd := range []string{"Content-Security-Policy", "Strict-Transport-Security", "X-Frame-Options", "X-Content-Type-Options"} {
			if h.Get(hd) == "" {
				t.Fatalf("header %s ausente", hd)
			}
		}
		if h.Get("Cache-Control") != "no-store" {
			t.Fatal("página autenticada cacheável")
		}
	})

	t.Run("USER não administra", func(t *testing.T) {
		form := url.Values{"csrf": {userCSRF}, "name": {"x"}, "email": {"user@teste.com"}, "role": {"ADMIN"}, "enabled": {"on"}, "current_password": {userPass}}
		for _, p := range []string{"/admin/users/" + userID, "/admin/users/" + adminID, "/admin/users/" + adminID + "/delete", "/admin/users/" + adminID + "/reset-mfa"} {
			if c, _, _ := e.do(user, "POST", p, form, nil); c != 404 {
				t.Fatalf("POST %s como USER: %d", p, c)
			}
			if c, _, _ := e.do(user, "GET", p, nil, nil); c != 404 {
				t.Fatalf("GET %s como USER: %d", p, c)
			}
		}
		if u, _ := e.st.UserByID(ctx, userID); u.Role != store.RoleUser {
			t.Fatal("USER se promoveu")
		}
		if _, err := e.st.UserByID(ctx, adminID); err != nil {
			t.Fatal("USER excluiu admin")
		}
		// e mesmo chamando o store direto, a checagem no banco barra
		if err := e.st.AdminDeleteUser(ctx, userID, adminID, ""); err != store.ErrForbidden {
			t.Fatalf("store aceitou ator USER: %v", err)
		}
	})

	t.Run("CSRF e origem", func(t *testing.T) {
		if c, _, _ := e.do(user, "POST", "/logout", url.Values{"csrf": {"errado"}}, nil); c != 403 {
			t.Fatalf("logout com csrf errado: %d", c)
		}
		if c, _, _ := e.do(user, "POST", "/logout", url.Values{"csrf": {userCSRF}}, map[string]string{"Origin": "https://evil.com"}); c != 403 {
			t.Fatalf("origem externa: %d", c)
		}
		if c, _, _ := e.do(user, "POST", "/logout", url.Values{"csrf": {userCSRF}}, map[string]string{"Origin": ""}); c != 403 {
			t.Fatalf("sem Origin: %d", c)
		}
		if c, _, _ := e.do(anon, "POST", "/login", url.Values{"email": {adminEmail}, "password": {adminPass}}, map[string]string{"Origin": "https://evil.com"}); c != 403 {
			t.Fatalf("login CSRF: %d", c)
		}
		if c, _, _ := e.do(user, "POST", "/mfa/setup", url.Values{"current_password": {userPass}}, nil); c != 403 {
			t.Fatalf("setup de MFA sem csrf: %d", c)
		}
		if c, _, _ := e.do(user, "PUT", "/users", nil, nil); c != 405 {
			t.Fatalf("PUT: %d", c)
		}
		if c, _, _ := e.do(anon, "GET", "/login", nil, map[string]string{"Host": "evil.com"}); c != 421 {
			t.Fatalf("Host inválido: %d", c)
		}
	})

	// ---------- admin: MFA obrigatório ----------

	admin := e.login(adminEmail, adminPass)
	adminCSRF := e.csrf(admin)

	t.Run("admin sem MFA não administra", func(t *testing.T) {
		if c, _, h := e.do(admin, "GET", "/admin/users/"+userID, nil, nil); c != 303 || h.Get("Location") != "/mfa?msg=mfa_required" {
			t.Fatalf("GET admin sem MFA: %d %s", c, h.Get("Location"))
		}
		f := url.Values{"csrf": {adminCSRF}, "current_password": {adminPass}}
		if c, _, _ := e.do(admin, "POST", "/admin/users/"+userID+"/delete", f, nil); c != 404 {
			t.Fatalf("POST admin sem MFA: %d", c)
		}
		if _, body, _ := e.do(admin, "GET", "/users", nil, nil); strings.Contains(body, "/admin/") || strings.Contains(body, "user@teste.com") {
			t.Fatal("admin sem MFA vê a listagem administrativa")
		}
		if err := e.st.AdminDeleteUser(ctx, adminID, userID, ""); err != store.ErrForbidden {
			t.Fatalf("store aceitou admin sem MFA: %v", err)
		}
	})

	t.Run("cadastro do MFA exige senha e código certos", func(t *testing.T) {
		if c, _, _ := e.do(admin, "POST", "/mfa/setup", url.Values{"csrf": {adminCSRF}, "current_password": {"errada"}}, nil); c != 403 {
			t.Fatalf("setup com senha errada: %d", c)
		}
		c, _, _ := e.do(admin, "POST", "/mfa/setup", url.Values{"csrf": {adminCSRF}, "current_password": {adminPass}}, nil)
		if c != 200 {
			t.Fatalf("setup: %d", c)
		}
		if c, _, _ := e.do(admin, "POST", "/mfa/confirm", url.Values{"csrf": {adminCSRF}, "code": {"123456"}}, nil); c != 400 {
			t.Fatalf("confirmação com código errado: %d", c)
		}
		// o QR de um usuário só existe na sessão dele
		if c, _, _ := e.do(user, "GET", "/mfa/qr.png", nil, nil); c != 404 {
			t.Fatalf("QR acessível por outro usuário: %d", c)
		}
		if u, _ := e.st.UserByID(ctx, adminID); u.MFAEnabled {
			t.Fatal("MFA ativado sem código válido")
		}
	})

	adminSecret, _ := e.enrollMFA(admin, adminPass)
	promote := url.Values{"csrf": {adminCSRF}, "name": {"Usuario"}, "email": {"user@teste.com"}, "role": {"ADMIN"}, "enabled": {"on"}}

	t.Run("admin com MFA acessa", func(t *testing.T) {
		if c, _, _ := e.do(admin, "GET", "/admin/users/"+userID, nil, nil); c != 200 {
			t.Fatalf("GET admin com MFA: %d", c)
		}
		if _, body, _ := e.do(admin, "GET", "/users", nil, nil); !strings.Contains(body, "user@teste.com") {
			t.Fatal("admin com MFA não vê a listagem administrativa")
		}
	})

	t.Run("step-up exige senha, código e CSRF", func(t *testing.T) {
		f := e.confirm(promote, "senha errada qualquer", adminSecret)
		if c, _, _ := e.do(admin, "POST", "/admin/users/"+userID, f, nil); c != 403 {
			t.Fatalf("senha errada: %d", c)
		}
		f = e.confirm(promote, adminPass, nil)
		f.Set("current_code", auth.TOTP(adminSecret, auth.TimeStep(e.clock.Now())-10)) // fora da janela
		if c, _, _ := e.do(admin, "POST", "/admin/users/"+userID, f, nil); c != 403 {
			t.Fatalf("código errado: %d", c)
		}
		f = e.confirm(promote, adminPass, nil) // sem código
		if c, _, _ := e.do(admin, "POST", "/admin/users/"+userID, f, nil); c != 403 {
			t.Fatalf("sem código: %d", c)
		}
		f = e.confirm(promote, adminPass, adminSecret)
		f.Set("csrf", "x")
		if c, _, _ := e.do(admin, "POST", "/admin/users/"+userID, f, nil); c != 403 {
			t.Fatalf("csrf errado: %d", c)
		}
		f = e.confirm(promote, adminPass, adminSecret)
		f.Set("role", "ROOT")
		if c, _, _ := e.do(admin, "POST", "/admin/users/"+userID, f, nil); c != 400 {
			t.Fatalf("role inválida: %d", c)
		}
		if u, _ := e.st.UserByID(ctx, userID); u.Role != store.RoleUser {
			t.Fatal("alteração aplicada com step-up inválido")
		}
	})

	t.Run("código do step-up não pode ser reutilizado", func(t *testing.T) {
		f := e.confirm(url.Values{"csrf": {adminCSRF}, "name": {"Usuario Editado"}, "email": {"user@teste.com"}, "role": {"USER"}, "enabled": {"on"}}, adminPass, adminSecret)
		if c, _, _ := e.do(admin, "POST", "/admin/users/"+userID, f, nil); c != 303 {
			t.Fatalf("primeiro uso: %d", c)
		}
		f.Set("name", "Replay")
		if c, _, _ := e.do(admin, "POST", "/admin/users/"+userID, f, nil); c != 403 {
			t.Fatalf("replay do código aceito: %d", c)
		}
		if u, _ := e.st.UserByID(ctx, userID); u.Name != "Usuario Editado" {
			t.Fatal("replay alterou o usuário")
		}
	})

	t.Run("admin não se rebaixa nem se exclui", func(t *testing.T) {
		f := e.confirm(url.Values{"csrf": {adminCSRF}, "name": {"Admin"}, "email": {adminEmail}, "role": {"USER"}, "enabled": {"on"}}, adminPass, adminSecret)
		if c, _, _ := e.do(admin, "POST", "/admin/users/"+adminID, f, nil); c != 409 {
			t.Fatalf("auto-rebaixamento: %d", c)
		}
		f = e.confirm(url.Values{"csrf": {adminCSRF}}, adminPass, adminSecret)
		if c, _, _ := e.do(admin, "POST", "/admin/users/"+adminID+"/delete", f, nil); c != 409 {
			t.Fatalf("auto-exclusão: %d", c)
		}
		f = e.confirm(url.Values{"csrf": {adminCSRF}}, adminPass, adminSecret)
		if c, _, _ := e.do(admin, "POST", "/admin/users/"+adminID+"/reset-mfa", f, nil); c != 409 {
			t.Fatalf("auto-reset de MFA: %d", c)
		}
	})

	t.Run("promoção encerra sessões do alvo", func(t *testing.T) {
		if c, _, h := e.do(admin, "POST", "/admin/users/"+userID, e.confirm(promote, adminPass, adminSecret), nil); c != 303 || h.Get("Location") != "/users?msg=updated" {
			t.Fatalf("promoção: %d", c)
		}
		if c, _, _ := e.do(user, "GET", "/users", nil, nil); c != 303 {
			t.Fatal("sessão antiga do alvo continuou válida após mudança de role")
		}
	})

	t.Run("admin recém-promovido sem MFA não administra", func(t *testing.T) {
		c := e.login("user@teste.com", userPass)
		if code, _, h := e.do(c, "GET", "/admin/users/"+adminID, nil, nil); code != 303 || h.Get("Location") != "/mfa?msg=mfa_required" {
			t.Fatalf("novo admin sem MFA: %d", code)
		}
		if err := e.st.AdminDeleteUser(ctx, userID, adminID, ""); err != store.ErrForbidden {
			t.Fatalf("store aceitou novo admin sem MFA: %v", err)
		}
	})

	t.Run("exclusão", func(t *testing.T) {
		xssID := e.userID("xss@teste.com")
		if c, _, _ := e.do(admin, "POST", "/admin/users/"+xssID+"/delete", e.confirm(url.Values{"csrf": {adminCSRF}}, adminPass, adminSecret), nil); c != 303 {
			t.Fatalf("exclusão: %d", c)
		}
		if _, err := e.st.UserByID(ctx, xssID); err != store.ErrNotFound {
			t.Fatal("usuário não excluído")
		}
		if c, _, _ := e.do(admin, "GET", "/admin/users/not-a-uuid", nil, nil); c != 404 {
			t.Fatalf("id inválido: %d", c)
		}
	})

	t.Run("logout invalida no servidor", func(t *testing.T) {
		c := e.loginMFA(adminEmail, adminPass, adminSecret)
		tok := e.csrf(c)
		u, _ := url.Parse(e.ts.URL)
		old := c.Jar.Cookies(u)
		e.do(c, "POST", "/logout", url.Values{"csrf": {tok}}, nil)
		replay := e.client()
		replay.Jar.SetCookies(u, old)
		if code, _, _ := e.do(replay, "GET", "/users", nil, nil); code != 303 {
			t.Fatal("cookie reutilizado após logout")
		}
	})

	// ---------- login com MFA ----------

	e.register("Com MFA", "mfa@teste.com", nil)
	mfaID := e.userID("mfa@teste.com")
	mfaSecret, mfaCodes := e.enrollMFA(e.login("mfa@teste.com", userPass), userPass)

	t.Run("senha certa não basta", func(t *testing.T) {
		c := e.client()
		code, _, h := e.do(c, "POST", "/login", url.Values{"email": {"mfa@teste.com"}, "password": {userPass}}, nil)
		if code != 303 || h.Get("Location") != "/login/mfa" {
			t.Fatalf("login: %d %s", code, h.Get("Location"))
		}
		// o cookie do desafio não é uma sessão
		if code, _, _ := e.do(c, "GET", "/users", nil, nil); code != 303 {
			t.Fatalf("desafio MFA deu acesso: %d", code)
		}
		if code, _, _ := e.do(c, "GET", "/login/mfa", nil, nil); code != 200 {
			t.Fatalf("tela do código: %d", code)
		}
		if code, _, _ := e.do(c, "POST", "/login/mfa", url.Values{"code": {"000000"}}, nil); code != 401 {
			t.Fatalf("código errado: %d", code)
		}
		if code, _, h := e.do(c, "POST", "/login/mfa", url.Values{"code": {e.code(mfaSecret)}}, nil); code != 303 || h.Get("Location") != "/users" {
			t.Fatalf("código certo: %d", code)
		}
	})

	t.Run("código do login não pode ser reutilizado", func(t *testing.T) {
		used := e.code(mfaSecret)
		c := e.client()
		e.do(c, "POST", "/login", url.Values{"email": {"mfa@teste.com"}, "password": {userPass}}, nil)
		if code, _, _ := e.do(c, "POST", "/login/mfa", url.Values{"code": {used}}, nil); code != 303 {
			t.Fatalf("primeiro uso: %d", code)
		}
		c2 := e.client()
		e.do(c2, "POST", "/login", url.Values{"email": {"mfa@teste.com"}, "password": {userPass}}, nil)
		if code, _, _ := e.do(c2, "POST", "/login/mfa", url.Values{"code": {used}}, nil); code != 401 {
			t.Fatalf("replay aceito: %d", code)
		}
		// recupera o limite com um login certo
		if code, _, _ := e.do(c2, "POST", "/login/mfa", url.Values{"code": {e.code(mfaSecret)}}, nil); code != 303 {
			t.Fatalf("login certo depois do replay: %d", code)
		}
	})

	t.Run("código de recuperação vale uma vez", func(t *testing.T) {
		c := e.client()
		e.do(c, "POST", "/login", url.Values{"email": {"mfa@teste.com"}, "password": {userPass}}, nil)
		if code, _, _ := e.do(c, "POST", "/login/mfa", url.Values{"code": {mfaCodes[0]}}, nil); code != 303 {
			t.Fatalf("código de recuperação: %d", code)
		}
		c = e.client()
		e.do(c, "POST", "/login", url.Values{"email": {"mfa@teste.com"}, "password": {userPass}}, nil)
		if code, _, _ := e.do(c, "POST", "/login/mfa", url.Values{"code": {mfaCodes[0]}}, nil); code != 401 {
			t.Fatalf("código de recuperação reutilizado: %d", code)
		}
		// outro código, digitado em maiúsculas e sem hífen
		typed := strings.ToUpper(strings.ReplaceAll(mfaCodes[1], "-", ""))
		if code, _, _ := e.do(c, "POST", "/login/mfa", url.Values{"code": {typed}}, nil); code != 303 {
			t.Fatalf("segundo código de recuperação: %d", code)
		}
	})

	t.Run("segredo cifrado no banco", func(t *testing.T) {
		conn := superConn(t, ctx)
		defer conn.Close(ctx)
		var blob []byte
		var n int
		conn.QueryRow(ctx, "SELECT mfa_secret FROM users WHERE id = $1::uuid", mfaID).Scan(&blob)
		conn.QueryRow(ctx, "SELECT count(*) FROM mfa_recovery_codes WHERE user_id = $1::uuid AND code_hash = $2", mfaID, []byte(mfaCodes[2])).Scan(&n)
		if len(blob) == 0 || bytes.Contains(blob, mfaSecret) || bytes.Contains(blob, []byte(b32.EncodeToString(mfaSecret))) {
			t.Fatal("segredo TOTP em claro no banco")
		}
		if n != 0 {
			t.Fatal("código de recuperação em claro no banco")
		}
		// copiar o segredo cifrado de um usuário para outro não funciona
		var adminBlob []byte
		conn.QueryRow(ctx, "SELECT mfa_secret FROM users WHERE id = $1::uuid", adminID).Scan(&adminBlob)
		if _, err := e.srv.mfa.Open(mfaID, adminBlob); err == nil {
			t.Fatal("segredo de outro usuário foi aceito")
		}
	})

	t.Run("5 códigos errados encerram o desafio e bloqueiam", func(t *testing.T) {
		e.register("Alvo", "alvo@teste.com", nil)
		alvoSecret, _ := e.enrollMFA(e.login("alvo@teste.com", userPass), userPass)
		c := e.client()
		e.do(c, "POST", "/login", url.Values{"email": {"alvo@teste.com"}, "password": {userPass}}, nil)
		for i := 0; i < store.MFAChallengeAttempts-1; i++ {
			if code, _, _ := e.do(c, "POST", "/login/mfa", url.Values{"code": {"000000"}}, nil); code != 401 {
				t.Fatalf("tentativa %d: %d", i, code)
			}
		}
		base, _ := url.Parse(e.ts.URL)
		oldCookies := c.Jar.Cookies(base) // guarda o cookie do desafio antes de ele morrer
		if code, _, h := e.do(c, "POST", "/login/mfa", url.Values{"code": {"000000"}}, nil); code != 303 || h.Get("Location") != "/login?msg=mfa_expired" {
			t.Fatalf("desafio não encerrou: %d %s", code, h.Get("Location"))
		}
		// reenviar o cookie antigo com o código CERTO: o servidor já apagou o desafio
		replay := e.client()
		replay.Jar.SetCookies(base, oldCookies)
		if code, _, h := e.do(replay, "POST", "/login/mfa", url.Values{"code": {e.code(alvoSecret)}}, nil); code != 303 || h.Get("Location") != "/login?msg=mfa_expired" {
			t.Fatalf("desafio morto ainda aceita código: %d %s", code, h.Get("Location"))
		}
		// novo desafio (senha certa de novo) continua bloqueado por usuário
		c = e.client()
		e.do(c, "POST", "/login", url.Values{"email": {"alvo@teste.com"}, "password": {userPass}}, nil)
		if code, _, _ := e.do(c, "POST", "/login/mfa", url.Values{"code": {e.code(alvoSecret)}}, nil); code != 429 {
			t.Fatalf("limite por usuário não segurou: %d", code)
		}
	})

	t.Run("USER desativa o próprio MFA, admin não", func(t *testing.T) {
		c := e.loginMFA("mfa@teste.com", userPass, mfaSecret)
		tok := e.csrf(c)
		if code, _, _ := e.do(c, "POST", "/mfa/disable", e.confirm(url.Values{"csrf": {tok}}, userPass, nil), nil); code != 403 {
			t.Fatalf("desativar sem código: %d", code)
		}
		if code, _, h := e.do(c, "POST", "/mfa/disable", e.confirm(url.Values{"csrf": {tok}}, userPass, mfaSecret), nil); code != 303 || h.Get("Location") != "/mfa?msg=mfa_disabled" {
			t.Fatalf("desativar: %d", code)
		}
		if u, _ := e.st.UserByID(ctx, mfaID); u.MFAEnabled {
			t.Fatal("MFA continuou ativo")
		}
		if code, _, _ := e.do(admin, "POST", "/mfa/disable", e.confirm(url.Values{"csrf": {adminCSRF}}, adminPass, adminSecret), nil); code != 403 {
			t.Fatalf("admin desativou o próprio MFA: %d", code)
		}
		if err := e.st.DisableOwnMFA(ctx, adminID, "x", ""); err != store.ErrForbidden {
			t.Fatalf("store desativou MFA de admin: %v", err)
		}
	})

	t.Run("admin reseta o MFA de outro usuário", func(t *testing.T) {
		alvoID := e.userID("alvo@teste.com")
		if code, _, h := e.do(admin, "POST", "/admin/users/"+alvoID+"/reset-mfa", e.confirm(url.Values{"csrf": {adminCSRF}}, adminPass, adminSecret), nil); code != 303 || h.Get("Location") != "/users?msg=mfa_reset" {
			t.Fatalf("reset: %d", code)
		}
		if u, _ := e.st.UserByID(ctx, alvoID); u.MFAEnabled {
			t.Fatal("MFA não foi removido")
		}
		e.login("alvo@teste.com", userPass) // entra só com a senha de novo
	})

	// ---------- brute force e limites ----------

	t.Run("brute force bloqueia o atacante, não a vítima", func(t *testing.T) {
		e.register("Vitima", "vitima@teste.com", nil)
		attacker := map[string]string{"X-Real-IP": "203.0.113.66"}
		victim := map[string]string{"X-Real-IP": "198.51.100.7"}
		for i := 0; i < 5; i++ {
			if c, _, _ := e.do(anon, "POST", "/login", url.Values{"email": {"vitima@teste.com"}, "password": {"errada"}}, attacker); c != 401 {
				t.Fatalf("tentativa %d: %d", i, c)
			}
		}
		// atacante bloqueado para essa conta, mesmo acertando a senha
		if c, _, _ := e.do(anon, "POST", "/login", url.Values{"email": {"vitima@teste.com"}, "password": {userPass}}, attacker); c != 429 {
			t.Fatalf("atacante não foi bloqueado: %d", c)
		}
		// a vítima, de outro IP, continua entrando (antes: DoS de conta)
		if c, _, _ := e.do(e.client(), "POST", "/login", url.Values{"email": {"vitima@teste.com"}, "password": {userPass}}, victim); c != 303 {
			t.Fatalf("vítima foi travada pelo atacante: %d", c)
		}
	})

	t.Run("ataque distribuído bloqueia a conta no banco", func(t *testing.T) {
		e.register("Lock", "lock@teste.com", nil)
		id := e.userID("lock@teste.com")
		for i := 0; i < store.MaxFailedLogins; i++ {
			if err := e.st.RecordLoginFailure(ctx, id); err != nil {
				t.Fatal(err)
			}
		}
		hdr := map[string]string{"X-Real-IP": "192.0.2.10"}
		if c, _, _ := e.do(e.client(), "POST", "/login", url.Values{"email": {"lock@teste.com"}, "password": {userPass}}, hdr); c != 401 {
			t.Fatalf("conta não bloqueou: %d", c)
		}
	})

	t.Run("limite de sessões por usuário", func(t *testing.T) {
		for i := 0; i < store.MaxSessionsPerUser+3; i++ {
			e.login("vitima@teste.com", userPass)
		}
		conn := superConn(t, ctx)
		defer conn.Close(ctx)
		var n int
		conn.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE user_id = $1::uuid", e.userID("vitima@teste.com")).Scan(&n)
		if n > store.MaxSessionsPerUser {
			t.Fatalf("%d sessões ativas, limite %d", n, store.MaxSessionsPerUser)
		}
	})

	t.Run("audit log imutável", func(t *testing.T) {
		conn := superConn(t, ctx)
		defer conn.Close(ctx)
		if _, err := conn.Exec(ctx, "DELETE FROM audit_log"); err == nil {
			t.Fatal("audit_log permitiu DELETE")
		}
	})

	t.Run("papel do app tem privilégio mínimo", func(t *testing.T) {
		appURL, _ := url.Parse(os.Getenv("TEST_DATABASE_URL"))
		appURL.User = url.UserPassword("app_rw", "app_rw_test")
		conn, err := pgx.Connect(ctx, appURL.String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(ctx)
		for _, q := range []string{
			"DELETE FROM audit_log",
			"UPDATE audit_log SET result = 'x'",
			"TRUNCATE audit_log",
			"ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_change",
			"DROP TRIGGER audit_log_no_change ON audit_log",
			"UPDATE users SET password_hash = 'x'",
			"ALTER TABLE users DROP CONSTRAINT users_role_check",
			"ALTER TABLE users DROP CONSTRAINT users_mfa_consistent",
			"UPDATE mfa_challenges SET expires_at = now() + interval '1 day'",
			"UPDATE mfa_recovery_codes SET code_hash = '\\x00'",
			"CREATE TABLE evil (id int)",
			"CREATE ROLE evil",
		} {
			if _, err := conn.Exec(ctx, q); err == nil {
				t.Errorf("app_rw conseguiu executar: %s", q)
			}
		}
	})

	// Por último: trava o step-up do admin por 15 min.
	t.Run("step-up errado repetido derruba a sessão", func(t *testing.T) {
		c := e.loginMFA(adminEmail, adminPass, adminSecret)
		tok := e.csrf(c)
		f := url.Values{"csrf": {tok}, "name": {"Usuario"}, "email": {"user@teste.com"}, "role": {"USER"}, "enabled": {"on"}, "current_password": {"chute errado"}, "current_code": {"000000"}}
		var code int
		var h http.Header
		for i := 0; i < 5; i++ {
			code, _, h = e.do(c, "POST", "/admin/users/"+userID, f, nil)
			if i < 4 && code != 403 {
				t.Fatalf("tentativa %d: %d", i, code)
			}
		}
		if code != 303 || h.Get("Location") != "/login?msg=reauth" {
			t.Fatalf("sessão não foi encerrada: %d %s", code, h.Get("Location"))
		}
		if code, _, _ := e.do(c, "GET", "/users", nil, nil); code != 303 {
			t.Fatal("sessão continuou válida após estourar o step-up")
		}
		if u, _ := e.st.UserByID(ctx, userID); u.Role != store.RoleAdmin {
			t.Fatal("alteração aplicada sem step-up válido")
		}
	})
}
