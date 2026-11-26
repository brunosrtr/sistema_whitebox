// Package auth contém hashing de senha (Argon2id + pepper) e validação de
// entradas de credenciais.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

// Parâmetros acima do mínimo da OWASP (19 MiB, t=2, p=1).
const (
	argonMemory  uint32 = 64 * 1024 // KiB
	argonTime    uint32 = 3
	argonThreads uint8  = 2
	argonKeyLen  uint32 = 32
	saltLen             = 16

	// Limite de hashes simultâneos: evita que um flood de logins esgote a
	// memória (4 x 64 MiB).
	maxConcurrentHashes = 4
	// Tempo máximo esperando uma vaga no semáforo. Sob flood, a requisição
	// recebe 503 em vez de ficar presa até o WriteTimeout.
	acquireTimeout = 3 * time.Second
)

var (
	ErrBadHash = errors.New("hash inválido")
	// ErrBusy indica sobrecarga, NUNCA senha errada. Quem chama não deve
	// contar isso como falha de login (senão um flood bloquearia contas).
	ErrBusy = errors.New("servidor ocupado")
)

type Hasher struct {
	pepper []byte
	sem    chan struct{}
	dummy  string
}

func NewHasher(pepper []byte) (*Hasher, error) {
	h := &Hasher{pepper: pepper, sem: make(chan struct{}, maxConcurrentHashes)}
	d, err := h.Hash(context.Background(), "senha-ficticia-para-equalizar-tempo")
	if err != nil {
		return nil, err
	}
	h.dummy = d
	return h, nil
}

func (h *Hasher) acquire(ctx context.Context) error {
	t := time.NewTimer(acquireTimeout)
	defer t.Stop()
	select {
	case h.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ErrBusy
	case <-t.C:
		return ErrBusy
	}
}

func (h *Hasher) release() { <-h.sem }

// prehash aplica o pepper (HMAC-SHA256). Um dump do banco sem o pepper não
// permite ataque offline.
func (h *Hasher) prehash(pw string) []byte {
	m := hmac.New(sha256.New, h.pepper)
	m.Write([]byte(pw))
	return m.Sum(nil)
}

func (h *Hasher) Hash(ctx context.Context, pw string) (string, error) {
	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	defer h.release()

	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey(h.prehash(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// Verify compara em tempo constante. Hashes com parâmetros fora dos limites
// esperados são rejeitados (evita DoS via hash adulterado).
func (h *Hasher) Verify(ctx context.Context, pw, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, ErrBadHash
	}
	var v int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil || v != argon2.Version {
		return false, ErrBadHash
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false, ErrBadHash
	}
	if m != argonMemory || t != argonTime || p != argonThreads {
		return false, ErrBadHash
	}
	b64 := base64.RawStdEncoding
	salt, err := b64.DecodeString(parts[4])
	if err != nil || len(salt) != saltLen {
		return false, ErrBadHash
	}
	want, err := b64.DecodeString(parts[5])
	if err != nil || len(want) != int(argonKeyLen) {
		return false, ErrBadHash
	}

	if err := h.acquire(ctx); err != nil {
		return false, err
	}
	defer h.release()
	got := argon2.IDKey(h.prehash(pw), salt, t, m, p, argonKeyLen)
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// VerifyDummy gasta o mesmo tempo de uma verificação real. Usado quando o
// usuário não existe, para não revelar isso por timing. Só devolve erro em
// caso de sobrecarga (ErrBusy).
func (h *Hasher) VerifyDummy(ctx context.Context, pw string) error {
	_, err := h.Verify(ctx, pw, h.dummy)
	return err
}
