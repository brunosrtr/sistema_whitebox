package web

// Testes de concorrência: um atacante não manda uma tentativa por vez, manda
// dezenas em paralelo. Os limites precisam valer também nesse caso, e não
// só quando as requisições chegam em fila.

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"sistema-seguro/internal/store"
)

const burst = 40

// postRaw é um POST sem t.Fatal, seguro para usar em goroutines.
func (e *env) postRaw(c *http.Client, path string, form url.Values, hdr map[string]string) int {
	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", e.ts.URL)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := c.Do(req)
	if err != nil {
		return 0
	}
	res.Body.Close()
	return res.StatusCode
}

func (e *env) parallel(n int, f func()) {
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start // largam juntas
			f()
		}()
	}
	close(start)
	wg.Wait()
}

// evaluated conta, no audit log, quantas tentativas foram de fato conferidas.
func (e *env) evaluated(t *testing.T, action, targetID string) int {
	ctx := context.Background()
	conn := superConn(t, ctx)
	defer conn.Close(ctx)
	var n int
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM audit_log WHERE action = $1 AND result = 'fail' AND target_id = $2::uuid", action, targetID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestConcurrentGuessing(t *testing.T) {
	e := setupEnv(t)

	t.Run("códigos MFA em paralelo no mesmo desafio", func(t *testing.T) {
		e.register("Alvo MFA", "race-mfa@teste.com", nil)
		e.enrollMFA(e.login("race-mfa@teste.com", userPass), userPass)
		id := e.userID("race-mfa@teste.com")
		c := e.client()
		if code, _, h := e.do(c, "POST", "/login", url.Values{"email": {"race-mfa@teste.com"}, "password": {userPass}}, nil); code != 303 || h.Get("Location") != "/login/mfa" {
			t.Fatalf("login: %d", code)
		}
		e.parallel(burst, func() { e.postRaw(c, "/login/mfa", url.Values{"code": {"000000"}}, nil) })
		if got := e.evaluated(t, "login_mfa", id); got > store.MFAChallengeAttempts {
			t.Fatalf("%d códigos conferidos em paralelo num desafio (limite %d)", got, store.MFAChallengeAttempts)
		}
	})

	t.Run("senhas em paralelo do mesmo IP", func(t *testing.T) {
		e.register("Alvo Senha", "race-pw@teste.com", nil)
		id := e.userID("race-pw@teste.com")
		hdr := map[string]string{"X-Real-IP": "203.0.113.99"}
		e.parallel(burst, func() {
			e.postRaw(e.client(), "/login", url.Values{"email": {"race-pw@teste.com"}, "password": {"chute errado"}}, hdr)
		})
		if got := e.evaluated(t, "login", id); got > 5 {
			t.Fatalf("%d senhas conferidas em paralelo do mesmo IP (limite 5)", got)
		}
	})

	t.Run("step-up em paralelo com sessão roubada", func(t *testing.T) {
		admin := e.login(adminEmail, adminPass)
		secret, _ := e.enrollMFA(admin, adminPass)
		admin = e.loginMFA(adminEmail, adminPass, secret)
		tok := e.csrf(admin)
		adminID := e.userID(adminEmail)
		target := e.userID("race-pw@teste.com")
		f := url.Values{"csrf": {tok}, "name": {"x"}, "email": {"race-pw@teste.com"}, "role": {"ADMIN"}, "enabled": {"on"}, "current_password": {"chute errado"}, "current_code": {"000000"}}
		e.parallel(burst, func() { e.postRaw(admin, "/admin/users/"+target, f, nil) })
		if got := e.evaluated(t, "reauth", target); got > 5 {
			t.Fatalf("%d senhas de step-up conferidas em paralelo (limite 5); admin %s", got, adminID)
		}
	})
}

func TestLimitsCannotBeDodged(t *testing.T) {
	e := setupEnv(t)
	ctx := context.Background()

	t.Run("trocar de IPv6 dentro do mesmo /64 não zera o limite", func(t *testing.T) {
		e.register("Seis", "ipv6@teste.com", nil)
		bad := url.Values{"email": {"ipv6@teste.com"}, "password": {"chute errado"}}
		for i := 1; i <= 5; i++ {
			ip := map[string]string{"X-Real-IP": "2001:db8:1:2::" + string(rune('0'+i))}
			if code := e.postRaw(e.client(), "/login", bad, ip); code != 401 {
				t.Fatalf("tentativa %d: %d", i, code)
			}
		}
		if code := e.postRaw(e.client(), "/login", bad, map[string]string{"X-Real-IP": "2001:db8:1:2:ffff:ffff:ffff:ffff"}); code != 429 {
			t.Fatalf("outro IP do mesmo /64 não foi bloqueado: %d", code)
		}
		if code := e.postRaw(e.client(), "/login", bad, map[string]string{"X-Real-IP": "2001:db8:1:3::1"}); code != 401 {
			t.Fatalf("outro /64 foi bloqueado junto: %d", code)
		}
	})

	t.Run("teto persistente de erros de código MFA", func(t *testing.T) {
		admin := e.login(adminEmail, adminPass)
		adminSecret, _ := e.enrollMFA(admin, adminPass)
		e.register("Teto", "teto@teste.com", nil)
		secret, _ := e.enrollMFA(e.login("teto@teste.com", userPass), userPass)
		id := e.userID("teto@teste.com")

		conn := superConn(t, ctx)
		defer conn.Close(ctx)
		if _, err := conn.Exec(ctx, "UPDATE users SET mfa_failed_attempts = $2 WHERE id = $1::uuid", id, store.MaxMFAFailures-1); err != nil {
			t.Fatal(err)
		}
		c := e.client()
		e.do(c, "POST", "/login", url.Values{"email": {"teto@teste.com"}, "password": {userPass}}, nil)
		if code, _, _ := e.do(c, "POST", "/login/mfa", url.Values{"code": {"000000"}}, nil); code != 401 {
			t.Fatalf("100º erro: %d", code)
		}
		// atingido o teto, nem o código CERTO entra
		if code, _, _ := e.do(c, "POST", "/login/mfa", url.Values{"code": {e.code(secret)}}, nil); code != 403 {
			t.Fatalf("código certo aceito com o MFA travado: %d", code)
		}
		c = e.client()
		e.do(c, "POST", "/login", url.Values{"email": {"teto@teste.com"}, "password": {userPass}}, nil)
		if code, _, _ := e.do(c, "POST", "/login/mfa", url.Values{"code": {e.code(secret)}}, nil); code != 403 {
			t.Fatalf("novo desafio destravou o MFA: %d", code)
		}
		// um admin reseta, e o usuário volta a entrar
		admin = e.loginMFA(adminEmail, adminPass, adminSecret)
		f := e.confirm(url.Values{"csrf": {e.csrf(admin)}}, adminPass, adminSecret)
		if code, _, _ := e.do(admin, "POST", "/admin/users/"+id+"/reset-mfa", f, nil); code != 303 {
			t.Fatalf("reset: %d", code)
		}
		e.login("teto@teste.com", userPass)
		var n int
		conn.QueryRow(ctx, "SELECT mfa_failed_attempts FROM users WHERE id = $1::uuid", id).Scan(&n)
		if n != 0 {
			t.Fatalf("contador não zerou no reset: %d", n)
		}
	})
}
