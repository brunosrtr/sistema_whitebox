package auth

import (
	"errors"
	"net/mail"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MinPasswordRunes = 12
	MaxPasswordBytes = 128
	MaxNameRunes     = 80
	MaxEmailBytes    = 254
)

var (
	ErrEmail    = errors.New("e-mail inválido")
	ErrName     = errors.New("nome deve ter entre 1 e 80 caracteres, sem caracteres de controle")
	ErrPwShort  = errors.New("a senha deve ter pelo menos 12 caracteres")
	ErrPwLong   = errors.New("a senha deve ter no máximo 128 bytes")
	ErrPwCommon = errors.New("senha muito comum ou previsível")
	ErrPwMatch  = errors.New("as senhas não conferem")
)

// NormalizeEmail aceita apenas endereços ASCII simples (sem display name,
// sem comentários) e devolve em minúsculas. ASCII-only evita duplicatas por
// homógrafos Unicode (ex.: "аdmin" com 'а' cirílico).
func NormalizeEmail(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > MaxEmailBytes {
		return "", ErrEmail
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || c == '"' || c == '(' || c == ')' || c == '<' || c == '>' || c == ',' || c == ';' || c == '\\' {
			return "", ErrEmail
		}
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" || a.Address != s {
		return "", ErrEmail
	}
	at := strings.LastIndexByte(s, '@')
	if at < 1 || at == len(s)-1 || !strings.Contains(s[at+1:], ".") {
		return "", ErrEmail
	}
	return strings.ToLower(s), nil
}

func ValidateName(s string) (string, error) {
	s = strings.TrimSpace(s)
	if !utf8.ValidString(s) {
		return "", ErrName
	}
	n := utf8.RuneCountInString(s)
	if n < 1 || n > MaxNameRunes {
		return "", ErrName
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) { // inclui zero-width, RTL override
			return "", ErrName
		}
	}
	return s, nil
}

// Lista curta de senhas/padrões mais comuns. Em produção, trocar por uma
// lista offline maior (ex.: top 100k do HIBP).
var commonFragments = []string{
	"123456", "password", "passw0rd", "senha", "qwerty", "abc123", "111111", "000000",
	"iloveyou", "admin", "letmein", "welcome", "monkey", "dragon", "football",
	"brasil", "mudar123", "trocar", "changeme", "asdfgh", "zxcvbn", "1q2w3e",
	"qazwsx", "q1w2e3", "flamengo", "corinthians", "palmeiras", "gremio",
	"internacional", "jesus", "teste", "master", "princesa",
}

// Linhas do teclado ABNT/US e sequências comuns, usadas para detectar
// "andar pelo teclado" (ex.: "qwertyuiopas").
var keyboardRows = []string{
	"qwertyuiop", "asdfghjklç", "asdfghjkl", "zxcvbnm", "1234567890",
	"abcdefghijklmnopqrstuvwxyz",
}

// ValidatePassword segue NIST 800-63B: comprimento mínimo, sem regras de
// composição, e recusa senhas previsíveis. A checagem principal é o
// "resíduo": tira da senha os trechos comuns, o e-mail, o nome e as
// sequências (abcd, 1234, qwer); o que sobra precisa ter força própria.
// Assim "password12345678" (16 caracteres, mas só lixo previsível) é
// recusada, e "cavalo bateria grampo correto" passa.
func ValidatePassword(pw, email, name string) error {
	if !utf8.ValidString(pw) {
		return ErrPwCommon
	}
	if len(pw) > MaxPasswordBytes {
		return ErrPwLong
	}
	if utf8.RuneCountInString(pw) < MinPasswordRunes {
		return ErrPwShort
	}
	low := strings.ToLower(pw)

	// e-mail ou nome dentro da senha
	personal := []string{}
	if local, _, ok := strings.Cut(strings.ToLower(email), "@"); ok && len(local) >= 4 {
		personal = append(personal, local)
	}
	for _, part := range strings.Fields(strings.ToLower(name)) {
		if utf8.RuneCountInString(part) >= 4 {
			personal = append(personal, part)
		}
	}
	for _, p := range personal {
		if strings.Contains(low, p) {
			return ErrPwCommon
		}
	}

	// poucos caracteres distintos (ex.: "aaaaaaaaaaaa")
	distinct := map[rune]struct{}{}
	for _, r := range pw {
		distinct[r] = struct{}{}
	}
	if len(distinct) < 5 {
		return ErrPwCommon
	}
	if isMostlySequence(low) {
		return ErrPwCommon
	}

	// resíduo: o que sobra sem os trechos previsíveis
	residual := low
	for _, f := range commonFragments {
		residual = strings.ReplaceAll(residual, f, "")
	}
	residual = stripSequences(residual)
	if utf8.RuneCountInString(strings.Join(strings.Fields(residual), "")) < minResidualRunes {
		return ErrPwCommon
	}
	return nil
}

// Caracteres "imprevisíveis" que precisam sobrar depois de tirar os
// trechos comuns e as sequências.
const minResidualRunes = 8

// stripSequences remove trechos de 4+ caracteres em sequência (alfabética,
// numérica, repetida ou seguindo uma linha do teclado).
func stripSequences(s string) string {
	rs := []rune(s)
	var out []rune
	i := 0
	for i < len(rs) {
		j := i + 1
		for j < len(rs) && isSeqPair(rs[j-1], rs[j]) {
			j++
		}
		if j-i < 4 {
			out = append(out, rs[i:j]...)
		}
		i = j
	}
	return string(out)
}

func isSeqPair(a, b rune) bool {
	d := b - a
	return d == 0 || d == 1 || d == -1 || keyboardNeighbors(a, b)
}

// isMostlySequence detecta senhas formadas majoritariamente por sequências:
// alfabéticas/numéricas ("abcdefghijkl", "987654321012") ou que seguem uma
// linha do teclado ("qwertyuiopas"). Considera "sequencial" cada par de
// caracteres vizinhos (no alfabeto ou na linha do teclado, em qualquer
// direção) ou repetidos. Se 70% ou mais dos pares forem assim, rejeita.
func isMostlySequence(low string) bool {
	rs := []rune(low)
	if len(rs) < 2 {
		return false
	}
	seq := 0
	for i := 1; i < len(rs); i++ {
		if isSeqPair(rs[i-1], rs[i]) {
			seq++
		}
	}
	return seq*10 >= (len(rs)-1)*7
}

func keyboardNeighbors(a, b rune) bool {
	for _, row := range keyboardRows {
		r := []rune(row)
		for i := 1; i < len(r); i++ {
			if (r[i-1] == a && r[i] == b) || (r[i-1] == b && r[i] == a) {
				return true
			}
		}
	}
	return false
}
