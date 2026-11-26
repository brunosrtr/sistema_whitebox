package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	MFAChallengeTTL      = 5 * time.Minute
	MFAChallengeAttempts = 5
	MFASetupTTL          = 10 * time.Minute
	// Teto de erros de código SEGUIDOS por usuário (NIST 800-63B: no máximo
	// 100). Ao atingir, o MFA trava até um admin resetar. Só quem já sabe a
	// senha chega a errar o código, então isso não permite travar contas
	// de terceiros.
	MaxMFAFailures = 100
)

var (
	ErrMFAState  = errors.New("estado de MFA inválido")
	ErrMFALocked = errors.New("verificação em duas etapas bloqueada por excesso de tentativas")
)

// ---------- cadastro (enrollment) ----------

// SetMFAPending guarda um segredo novo (já cifrado), ainda não ativo.
// Só vira o segredo oficial depois que o usuário provar que o configurou,
// digitando um código válido (EnableMFA).
func (s *Store) SetMFAPending(ctx context.Context, userID string, sealed []byte) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE users SET mfa_pending_secret = $2, mfa_pending_expires = now() + make_interval(secs => $3)
		 WHERE id = $1::uuid AND NOT mfa_enabled`, userID, sealed, MFASetupTTL.Seconds())
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrMFAState
	}
	return nil
}

func (s *Store) MFAPending(ctx context.Context, userID string) ([]byte, error) {
	var sealed []byte
	err := s.pool.QueryRow(ctx,
		`SELECT mfa_pending_secret FROM users
		 WHERE id = $1::uuid AND NOT mfa_enabled AND mfa_pending_secret IS NOT NULL AND mfa_pending_expires > now()`,
		userID).Scan(&sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return sealed, err
}

// EnableMFA ativa o segredo pendente (o mesmo que foi conferido), grava o
// passo de tempo usado, troca os códigos de recuperação e encerra as outras
// sessões do usuário. Tudo numa transação.
func (s *Store) EnableMFA(ctx context.Context, userID string, sealed []byte, step int64, recovery [][]byte, keepToken string, ip string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// O WHERE exige que o pendente ainda seja exatamente o conferido: se o
	// usuário iniciou outra configuração no meio tempo, falha.
	tag, err := tx.Exec(ctx,
		`UPDATE users SET mfa_enabled = true, mfa_secret = mfa_pending_secret, mfa_last_step = $3,
		        mfa_pending_secret = NULL, mfa_pending_expires = NULL, mfa_failed_attempts = 0, updated_at = now()
		 WHERE id = $1::uuid AND NOT mfa_enabled AND mfa_pending_secret = $2 AND mfa_pending_expires > now()`,
		userID, sealed, step)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrMFAState
	}
	if err := replaceRecoveryCodes(ctx, tx, userID, recovery); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM sessions WHERE user_id = $1::uuid AND token_hash <> $2", userID, hashToken(keepToken)); err != nil {
		return err
	}
	if err := audit(ctx, tx, &userID, "mfa_enable", &userID, ip, "ok"); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func replaceRecoveryCodes(ctx context.Context, tx pgx.Tx, userID string, hashes [][]byte) error {
	if _, err := tx.Exec(ctx, "DELETE FROM mfa_recovery_codes WHERE user_id = $1::uuid", userID); err != nil {
		return err
	}
	for _, h := range hashes {
		if _, err := tx.Exec(ctx, "INSERT INTO mfa_recovery_codes (user_id, code_hash) VALUES ($1::uuid, $2)", userID, h); err != nil {
			return err
		}
	}
	return nil
}

// ---------- verificação ----------

// MFASecret devolve o segredo cifrado e o último passo usado.
func (s *Store) MFASecret(ctx context.Context, userID string) ([]byte, int64, error) {
	var sealed []byte
	var last int64
	err := s.pool.QueryRow(ctx,
		"SELECT mfa_secret, mfa_last_step FROM users WHERE id = $1::uuid AND mfa_enabled", userID).Scan(&sealed, &last)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, ErrNotFound
	}
	return sealed, last, err
}

// ConsumeMFAStep marca o passo como usado. Atômico: se duas requisições
// usarem o mesmo código ao mesmo tempo, só uma passa (anti replay).
func (s *Store) ConsumeMFAStep(ctx context.Context, userID string, step int64) (bool, error) {
	tag, err := s.pool.Exec(ctx,
		"UPDATE users SET mfa_last_step = $2 WHERE id = $1::uuid AND mfa_enabled AND mfa_last_step < $2", userID, step)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// ReserveMFAGuess reserva, ANTES de conferir, uma tentativa no contador
// persistente de erros. Atômico: requisições paralelas não passam do teto.
// Devolve ErrMFALocked quando o teto foi atingido.
func (s *Store) ReserveMFAGuess(ctx context.Context, userID string) error {
	tag, err := s.pool.Exec(ctx,
		"UPDATE users SET mfa_failed_attempts = mfa_failed_attempts + 1 WHERE id = $1::uuid AND mfa_failed_attempts < $2",
		userID, MaxMFAFailures)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrMFALocked
	}
	return nil
}

// ResetMFAFailures zera o contador depois de um código correto.
func (s *Store) ResetMFAFailures(ctx context.Context, userID string) error {
	_, err := s.pool.Exec(ctx, "UPDATE users SET mfa_failed_attempts = 0 WHERE id = $1::uuid", userID)
	return err
}

// UseRecoveryCode consome um código de recuperação (uso único, atômico).
func (s *Store) UseRecoveryCode(ctx context.Context, userID string, hash []byte) (bool, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE mfa_recovery_codes SET used_at = now()
		 WHERE user_id = $1::uuid AND code_hash = $2 AND used_at IS NULL
		   AND EXISTS (SELECT 1 FROM users WHERE id = $1::uuid AND mfa_enabled)`, userID, hash)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s *Store) RecoveryCodesLeft(ctx context.Context, userID string) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, "SELECT count(*) FROM mfa_recovery_codes WHERE user_id = $1::uuid AND used_at IS NULL", userID).Scan(&n)
	return n, err
}

// ---------- desativação ----------

func clearMFA(ctx context.Context, tx pgx.Tx, userID string) error {
	if _, err := tx.Exec(ctx,
		`UPDATE users SET mfa_enabled = false, mfa_secret = NULL, mfa_last_step = 0,
		        mfa_pending_secret = NULL, mfa_pending_expires = NULL, mfa_failed_attempts = 0, updated_at = now()
		 WHERE id = $1::uuid`, userID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "DELETE FROM mfa_recovery_codes WHERE user_id = $1::uuid", userID)
	return err
}

// DisableOwnMFA: só para USER. Para ADMIN o MFA é obrigatório; a condição
// está no SQL, então nem um handler com bug consegue desligar o de um admin.
func (s *Store) DisableOwnMFA(ctx context.Context, userID, keepToken, ip string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var role string
	err = tx.QueryRow(ctx, "SELECT role FROM users WHERE id = $1::uuid AND mfa_enabled FOR UPDATE", userID).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrMFAState
	}
	if err != nil {
		return err
	}
	if role != RoleUser {
		return ErrForbidden
	}
	if err := clearMFA(ctx, tx, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM sessions WHERE user_id = $1::uuid AND token_hash <> $2", userID, hashToken(keepToken)); err != nil {
		return err
	}
	if err := audit(ctx, tx, &userID, "mfa_disable", &userID, ip, "ok"); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// AdminResetMFA: um admin (efetivo, conferido no banco) remove o MFA de
// outro usuário, por exemplo quando ele perde o celular. As sessões do alvo
// são encerradas; se o alvo for admin, ele terá de cadastrar MFA de novo
// antes de voltar a administrar.
func (s *Store) AdminResetMFA(ctx context.Context, actorID, targetID, ip string) error {
	if actorID == targetID {
		return ErrSelf
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := lockAndCheckActor(ctx, tx, actorID); err != nil {
		return err
	}
	if _, err := targetForUpdate(ctx, tx, targetID); err != nil {
		return err
	}
	if err := clearMFA(ctx, tx, targetID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM sessions WHERE user_id = $1::uuid", targetID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "DELETE FROM mfa_challenges WHERE user_id = $1::uuid", targetID); err != nil {
		return err
	}
	if err := audit(ctx, tx, &actorID, "admin_reset_mfa", &targetID, ip, "ok"); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ---------- desafio de login ----------

// CreateMFAChallenge é chamado depois da senha correta. Devolve o token em
// claro (vai só para o cookie __Host-mfa); o banco guarda o SHA-256.
func (s *Store) CreateMFAChallenge(ctx context.Context, userID string) (string, error) {
	tok, err := randToken()
	if err != nil {
		return "", err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	// Um desafio por usuário: um login novo invalida o anterior.
	if _, err := tx.Exec(ctx, "DELETE FROM mfa_challenges WHERE user_id = $1::uuid", userID); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO mfa_challenges (token_hash, user_id, expires_at) VALUES ($1, $2::uuid, now() + make_interval(secs => $3))`,
		hashToken(tok), userID, MFAChallengeTTL.Seconds()); err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", err
	}
	return tok, nil
}

// MFAChallengeUser devolve o dono de um desafio válido, SEM gastar
// tentativa. Só para exibir a tela do código.
func (s *Store) MFAChallengeUser(ctx context.Context, tok string) (string, error) {
	if len(tok) != 43 {
		return "", ErrNotFound
	}
	var userID string
	err := s.pool.QueryRow(ctx,
		`SELECT user_id::text FROM mfa_challenges WHERE token_hash = $1 AND expires_at > now() AND attempts < $2`,
		hashToken(tok), MFAChallengeAttempts).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return userID, err
}

// ReserveMFAAttempt gasta uma tentativa do desafio ANTES de o código ser
// conferido, num único UPDATE. Assim N requisições paralelas no mesmo
// desafio conferem no máximo MFAChallengeAttempts códigos (antes, todas
// passavam pela checagem antes de qualquer erro ser contado).
// last=true indica que esta foi a última tentativa do desafio.
func (s *Store) ReserveMFAAttempt(ctx context.Context, tok string) (userID string, last bool, err error) {
	if len(tok) != 43 {
		return "", false, ErrNotFound
	}
	var attempts int
	err = s.pool.QueryRow(ctx,
		`UPDATE mfa_challenges SET attempts = attempts + 1
		 WHERE token_hash = $1 AND expires_at > now() AND attempts < $2
		 RETURNING user_id::text, attempts`,
		hashToken(tok), MFAChallengeAttempts).Scan(&userID, &attempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, ErrNotFound
	}
	if err != nil {
		return "", false, err
	}
	return userID, attempts >= MFAChallengeAttempts, nil
}

func (s *Store) DeleteMFAChallenge(ctx context.Context, tok string) error {
	_, err := s.pool.Exec(ctx, "DELETE FROM mfa_challenges WHERE token_hash = $1", hashToken(tok))
	return err
}
