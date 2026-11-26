package auth

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// Vetores de teste da RFC 6238, Apêndice B (SHA1, segredo ASCII
// "12345678901234567890"). A RFC usa 8 dígitos; conferimos o HOTP com 8 e
// também os 6 dígitos finais, que é o que os apps usam.
func TestRFC6238Vectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	vectors := map[int64]string{
		59:          "94287082",
		1111111109:  "07081804",
		1111111111:  "14050471",
		1234567890:  "89005924",
		2000000000:  "69279037",
		20000000000: "65353130",
	}
	for unix, want := range vectors {
		step := TimeStep(time.Unix(unix, 0))
		if got := hotp(secret, uint64(step), 8); got != want {
			t.Errorf("t=%d: hotp8 = %s, esperado %s", unix, got, want)
		}
		if got := TOTP(secret, step); got != want[2:] {
			t.Errorf("t=%d: totp6 = %s, esperado %s", unix, got, want[2:])
		}
	}
}

func newTestMFA(t *testing.T) *MFA {
	m, err := NewMFA([]byte(strings.Repeat("p", 32)))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestVerifyTOTPWindowAndReplay(t *testing.T) {
	m := newTestMFA(t)
	secret, _ := m.NewSecret()
	now := time.Unix(1_800_000_000, 0)
	cur := TimeStep(now)

	if step, ok := VerifyTOTP(secret, TOTP(secret, cur), now, 0); !ok || step != cur {
		t.Fatal("código atual recusado")
	}
	for _, d := range []int64{-1, 1} { // tolerância de relógio
		if _, ok := VerifyTOTP(secret, TOTP(secret, cur+d), now, 0); !ok {
			t.Fatalf("passo %+d recusado", d)
		}
	}
	for _, d := range []int64{-2, 2, -100} { // fora da janela
		if _, ok := VerifyTOTP(secret, TOTP(secret, cur+d), now, 0); ok {
			t.Fatalf("passo %+d aceito", d)
		}
	}
	// replay: passo já usado (ou anterior) é recusado
	if _, ok := VerifyTOTP(secret, TOTP(secret, cur), now, cur); ok {
		t.Fatal("replay do mesmo passo aceito")
	}
	if _, ok := VerifyTOTP(secret, TOTP(secret, cur-1), now, cur); ok {
		t.Fatal("passo anterior ao último usado aceito")
	}
	for _, bad := range []string{"", "12345", "1234567", "12345a", " 12345", "１２３４５６"} {
		if _, ok := VerifyTOTP(secret, bad, now, 0); ok {
			t.Fatalf("formato inválido aceito: %q", bad)
		}
	}
}

func TestSealOpen(t *testing.T) {
	m := newTestMFA(t)
	secret, _ := m.NewSecret()
	blob, err := m.Seal("user-a", secret)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, secret) {
		t.Fatal("segredo em claro no blob")
	}
	got, err := m.Open("user-a", blob)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatal("Open falhou")
	}
	// blob de outro usuário (AAD diferente) não abre
	if _, err := m.Open("user-b", blob); err == nil {
		t.Fatal("blob aberto com outro usuário")
	}
	// blob adulterado não abre
	blob[len(blob)-1] ^= 1
	if _, err := m.Open("user-a", blob); err == nil {
		t.Fatal("blob adulterado aceito")
	}
	// outra chave (outro pepper) não abre
	m2, _ := NewMFA([]byte(strings.Repeat("q", 32)))
	blob2, _ := m.Seal("user-a", secret)
	if _, err := m2.Open("user-a", blob2); err == nil {
		t.Fatal("blob aberto com outra chave")
	}
}

func TestRecoveryCodes(t *testing.T) {
	m := newTestMFA(t)
	codes, hashes, err := m.NewRecoveryCodes()
	if err != nil || len(codes) != RecoveryCodeCount || len(hashes) != RecoveryCodeCount {
		t.Fatal("geração falhou")
	}
	seen := map[string]bool{}
	for i, c := range codes {
		if seen[c] {
			t.Fatal("código repetido")
		}
		seen[c] = true
		// aceita o código digitado de jeitos diferentes
		for _, typed := range []string{c, strings.ToUpper(c), strings.ReplaceAll(c, "-", ""), " " + c + " "} {
			h, ok := m.RecoveryHash(typed)
			if !ok || !bytes.Equal(h, hashes[i]) {
				t.Fatalf("código %q digitado como %q não confere", c, typed)
			}
		}
	}
	for _, bad := range []string{"", "123456", "abcde-fghi", "abcde-fghijk", "abcde-fgh!j"} {
		if _, ok := m.RecoveryHash(bad); ok {
			t.Fatalf("formato inválido aceito: %q", bad)
		}
	}
}

func TestOTPAuthURI(t *testing.T) {
	m := newTestMFA(t)
	secret, _ := m.NewSecret()
	u := OTPAuthURI("Sistema Seguro", "ana@ex.com", secret)
	if !strings.HasPrefix(u, "otpauth://totp/Sistema%20Seguro:ana@ex.com?") || !strings.Contains(u, "secret="+b32.EncodeToString(secret)) {
		t.Fatalf("URI inesperada: %s", u)
	}
}
