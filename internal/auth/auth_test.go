package auth

import (
	"context"
	"strings"
	"testing"
)

func TestHashVerify(t *testing.T) {
	ctx := context.Background()
	h, err := NewHasher([]byte(strings.Repeat("p", 32)))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := h.Hash(ctx, "frase longa de teste 42")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := h.Verify(ctx, "frase longa de teste 42", enc); !ok {
		t.Fatal("senha correta rejeitada")
	}
	if ok, _ := h.Verify(ctx, "frase longa de teste 43", enc); ok {
		t.Fatal("senha errada aceita")
	}
	// pepper diferente: o mesmo hash não confere (dump do banco é inútil sem o pepper)
	h2, _ := NewHasher([]byte(strings.Repeat("q", 32)))
	if ok, _ := h2.Verify(ctx, "frase longa de teste 42", enc); ok {
		t.Fatal("hash conferiu com outro pepper")
	}
	// parâmetros adulterados (ex.: memória gigante para DoS, ou custo baixo)
	for _, bad := range []string{
		strings.Replace(enc, "m=65536", "m=4194304", 1),
		strings.Replace(enc, "t=3", "t=1", 1),
		"$argon2i$v=19$m=65536,t=3,p=2$AAAA$AAAA",
		"", "$$$$$$",
	} {
		if ok, err := h.Verify(ctx, "x", bad); ok || err == nil {
			t.Fatalf("hash adulterado aceito: %q", bad)
		}
	}
}

func TestNormalizeEmail(t *testing.T) {
	good := map[string]string{
		"Ana@Exemplo.com":  "ana@exemplo.com",
		" bob@ex.com.br  ": "bob@ex.com.br",
	}
	for in, want := range good {
		got, err := NormalizeEmail(in)
		if err != nil || got != want {
			t.Errorf("%q => %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{
		"", "semarroba", "a@b", "Nome <a@b.com>", "a@b.com, c@d.com",
		"аdmin@ex.com", // 'а' cirílico
		"a b@ex.com", "a@ex.com\r\nBcc: x@y.com", strings.Repeat("a", 250) + "@ex.com",
		"\"quoted\"@ex.com", "a@ex.com(comentario)",
	} {
		if _, err := NormalizeEmail(bad); err == nil {
			t.Errorf("aceitou %q", bad)
		}
	}
}

func TestValidateName(t *testing.T) {
	if _, err := ValidateName("Maria da Silva"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "   ", strings.Repeat("x", 81), "a\x00b", "evil\u202egnp.exe", "zero\u200bwidth", "line\nbreak"} {
		if _, err := ValidateName(bad); err == nil {
			t.Errorf("aceitou %q", bad)
		}
	}
}

func TestValidatePassword(t *testing.T) {
	if err := ValidatePassword("cavalo bateria grampo correto", "ana@ex.com", "Ana"); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"curta":                   "x@ex.com",
		"password1234":            "x@ex.com",
		"aaaaaaaaaaaaaaaa":        "x@ex.com",
		"joaosilva-2024!":         "joaosilva@ex.com",
		strings.Repeat("ab1", 50): "x@ex.com",
	}
	for pw, email := range cases {
		if err := ValidatePassword(pw, email, ""); err == nil {
			t.Errorf("aceitou %q", pw)
		}
	}
}

// Sobrecarga deve virar ErrBusy (503), nunca "senha errada".
func TestVerifyBusy(t *testing.T) {
	h, err := NewHasher([]byte(strings.Repeat("p", 32)))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxConcurrentHashes; i++ { // ocupa todas as vagas
		h.sem <- struct{}{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.Verify(ctx, "x", h.dummy); err != ErrBusy {
		t.Fatalf("esperava ErrBusy, veio %v", err)
	}
	if err := h.VerifyDummy(ctx, "x"); err != ErrBusy {
		t.Fatalf("VerifyDummy: esperava ErrBusy, veio %v", err)
	}
}

func TestPasswordSequences(t *testing.T) {
	for _, pw := range []string{
		"abcdefghijkl", "123456789012", "987654321098", "qwertyuiopas",
		"zyxwvutsrqpo", "asdfghjklzxc", "QWERTYUIOPASDF",
	} {
		if err := ValidatePassword(pw, "x@ex.com", ""); err == nil {
			t.Errorf("sequência aceita: %q", pw)
		}
	}
	for _, pw := range []string{
		"cavalo bateria grampo correto", "minha frase de 4 palavras", "Jx7#pL2!vQ9@mR4",
	} {
		if err := ValidatePassword(pw, "x@ex.com", "Fulano"); err != nil {
			t.Errorf("senha boa recusada: %q (%v)", pw, err)
		}
	}
}

// Senhas longas mas feitas só de trechos previsíveis, ou com o nome.
func TestPasswordResidual(t *testing.T) {
	for _, pw := range []string{
		"password12345678", "senha123456789", "qwerty12345678", "adminadmin1234",
		"brasil2024teste", "abcd1234qwer5678", "senhasenhasenha1",
	} {
		if err := ValidatePassword(pw, "x@ex.com", ""); err == nil {
			t.Errorf("senha previsível aceita: %q", pw)
		}
	}
	if err := ValidatePassword("Carolina-Souza#77", "c@ex.com", "Carolina Souza"); err == nil {
		t.Error("senha com o próprio nome aceita")
	}
	for _, pw := range []string{
		"senha do usuario comum de teste", "minhasenhaforte", "teste de senha forte 2024",
	} {
		if err := ValidatePassword(pw, "x@ex.com", "Fulano de Tal"); err != nil {
			t.Errorf("senha razoável recusada: %q (%v)", pw, err)
		}
	}
}
