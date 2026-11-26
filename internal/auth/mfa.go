package auth

// MFA com TOTP (RFC 6238): o mesmo padrão do Google Authenticator, Authy,
// Microsoft Authenticator etc.
//
// Decisões de segurança:
//   - o segredo TOTP é cifrado no banco com AES-256-GCM; a chave é derivada
//     do pepper (HKDF, rótulo próprio), então um dump do banco não basta;
//   - o ID do usuário entra como dado associado (AAD): copiar o segredo
//     cifrado de um usuário para outro não funciona;
//   - a verificação devolve o passo de tempo usado, que é gravado no banco.
//     Um código só vale uma vez (anti replay), mesmo dentro dos 30 s;
//   - códigos de recuperação têm 50 bits de entropia e são guardados como
//     HMAC-SHA256 (entropia alta dispensa hash lento).

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- HMAC-SHA1 é o algoritmo do TOTP (RFC 6238) e o único suportado por todos os apps autenticadores; HMAC-SHA1 não é afetado pelas colisões de SHA-1.
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	totpDigits = 6
	totpPeriod = 30 // segundos
	// Tolerância de relógio: aceita o passo anterior e o seguinte (±30 s).
	totpSkew     = 1
	mfaSecretLen = 20 // 160 bits, recomendado pela RFC 4226

	RecoveryCodeCount = 10
	recoveryCodeLen   = 10 // 10 x 5 bits = 50 bits
	// Alfabeto Crockford base32: sem I, L, O, U (evita confusão ao digitar).
	recoveryAlphabet = "0123456789abcdefghjkmnpqrstvwxyz"
)

var ErrMFASecret = errors.New("segredo MFA inválido")

type MFA struct {
	aead        cipher.AEAD
	recoveryKey []byte
}

func NewMFA(pepper []byte) (*MFA, error) {
	if len(pepper) < 32 {
		return nil, errors.New("pepper curto demais para derivar chaves de MFA")
	}
	// Chaves separadas por rótulo: comprometer uma não revela a outra, e
	// nenhuma é igual ao pepper usado no hash de senha.
	encKey, err := hkdf.Key(sha256.New, pepper, nil, "sistema-seguro/mfa-secret/v1", 32)
	if err != nil {
		return nil, err
	}
	recKey, err := hkdf.Key(sha256.New, pepper, nil, "sistema-seguro/mfa-recovery/v1", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &MFA{aead: aead, recoveryKey: recKey}, nil
}

// NewSecret gera um segredo TOTP aleatório.
func (m *MFA) NewSecret() ([]byte, error) {
	s := make([]byte, mfaSecretLen)
	if _, err := rand.Read(s); err != nil {
		return nil, err
	}
	return s, nil
}

// Seal cifra o segredo para guardar no banco: nonce || ciphertext.
func (m *MFA) Seal(userID string, secret []byte) ([]byte, error) {
	nonce := make([]byte, m.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return m.aead.Seal(nonce, nonce, secret, []byte(userID)), nil
}

// Open decifra e autentica. Falha se o blob foi alterado ou pertence a
// outro usuário.
func (m *MFA) Open(userID string, blob []byte) ([]byte, error) {
	n := m.aead.NonceSize()
	if len(blob) < n+m.aead.Overhead() {
		return nil, ErrMFASecret
	}
	secret, err := m.aead.Open(nil, blob[:n], blob[n:], []byte(userID))
	if err != nil || len(secret) != mfaSecretLen {
		return nil, ErrMFASecret
	}
	return secret, nil
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// EncodeSecret devolve o segredo em base32, em grupos de 4, para digitação
// manual no app autenticador.
func EncodeSecret(secret []byte) string {
	s := b32.EncodeToString(secret)
	var out strings.Builder
	for i, r := range s {
		if i > 0 && i%4 == 0 {
			out.WriteByte(' ')
		}
		out.WriteRune(r)
	}
	return out.String()
}

// OTPAuthURI é o conteúdo do QR code lido pelos apps autenticadores.
func OTPAuthURI(issuer, account string, secret []byte) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{}
	q.Set("secret", b32.EncodeToString(secret))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", fmt.Sprint(totpPeriod))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// TimeStep é o contador TOTP para o instante t.
func TimeStep(t time.Time) int64 { return t.Unix() / totpPeriod }

// HOTP (RFC 4226) com truncamento dinâmico.
func hotp(secret []byte, counter uint64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := (uint32(sum[off])&0x7f)<<24 | uint32(sum[off+1])<<16 | uint32(sum[off+2])<<8 | uint32(sum[off+3])
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, bin%mod)
}

// TOTP calcula o código de 6 dígitos de um passo de tempo.
func TOTP(secret []byte, step int64) string {
	return hotp(secret, uint64(step), totpDigits) // #nosec G115 -- passos de tempo são sempre positivos
}

// IsTOTPFormat: exatamente 6 dígitos ASCII.
func IsTOTPFormat(code string) bool {
	if len(code) != totpDigits {
		return false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	return true
}

// VerifyTOTP confere o código nos passos t-1, t e t+1 e devolve o passo que
// casou. Passos menores ou iguais a lastStep são recusados (já usados).
// Os três candidatos são sempre calculados e comparados em tempo constante.
func VerifyTOTP(secret []byte, code string, now time.Time, lastStep int64) (int64, bool) {
	if !IsTOTPFormat(code) || len(secret) != mfaSecretLen {
		return 0, false
	}
	cur := TimeStep(now)
	var matched int64
	ok := false
	for s := cur - totpSkew; s <= cur+totpSkew; s++ {
		if subtle.ConstantTimeCompare([]byte(TOTP(secret, s)), []byte(code)) == 1 && s > lastStep {
			matched, ok = s, true
		}
	}
	return matched, ok
}

// NewRecoveryCodes gera códigos de uso único no formato "xxxxx-xxxxx" e os
// hashes que vão para o banco. Os códigos em claro só são mostrados uma vez.
func (m *MFA) NewRecoveryCodes() ([]string, [][]byte, error) {
	codes := make([]string, RecoveryCodeCount)
	hashes := make([][]byte, RecoveryCodeCount)
	buf := make([]byte, recoveryCodeLen)
	for i := range codes {
		if _, err := rand.Read(buf); err != nil {
			return nil, nil, err
		}
		raw := make([]byte, recoveryCodeLen)
		for j, b := range buf {
			raw[j] = recoveryAlphabet[int(b)%len(recoveryAlphabet)] // 256 % 32 == 0: sem viés
		}
		codes[i] = string(raw[:5]) + "-" + string(raw[5:])
		hashes[i] = m.recoveryHash(string(raw))
	}
	return codes, hashes, nil
}

// RecoveryHash normaliza o que o usuário digitou e devolve o hash para
// busca no banco. ok=false se o formato não for de código de recuperação.
func (m *MFA) RecoveryHash(input string) ([]byte, bool) {
	s := strings.ToLower(strings.TrimSpace(input))
	s = strings.NewReplacer("-", "", " ", "", "o", "0", "i", "1", "l", "1").Replace(s)
	if len(s) != recoveryCodeLen {
		return nil, false
	}
	for i := 0; i < len(s); i++ {
		if !strings.ContainsRune(recoveryAlphabet, rune(s[i])) {
			return nil, false
		}
	}
	return m.recoveryHash(s), true
}

func (m *MFA) recoveryHash(normalized string) []byte {
	mac := hmac.New(sha256.New, m.recoveryKey)
	mac.Write([]byte(normalized))
	return mac.Sum(nil)
}
