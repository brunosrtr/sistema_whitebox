// Package store concentra todo acesso ao banco. Só queries parametrizadas;
// nenhuma concatenação de SQL.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var schemaSQL string

const (
	RoleUser  = "USER"
	RoleAdmin = "ADMIN"

	SessionIdle     = 15 * time.Minute
	SessionAbsolute = 8 * time.Hour

	// Bloqueio da conta no banco: só para ataque distribuído (muitos IPs
	// contra a mesma conta). O bloqueio fino é por IP+conta, em memória, no
	// handler: assim um atacante não consegue travar a conta da vítima.
	MaxFailedLogins = 20
	LockDuration    = 15 * time.Minute

	// Máximo de sessões simultâneas por usuário; as mais antigas caem.
	MaxSessionsPerUser = 5

	// NoUserID é usado para manter o mesmo custo de banco no login de
	// e-mail inexistente (paridade de tempo anti enumeração).
	NoUserID = "00000000-0000-0000-0000-000000000000"
)

var (
	ErrNotFound  = errors.New("não encontrado")
	ErrConflict  = errors.New("e-mail já em uso")
	ErrForbidden = errors.New("operação não permitida")
	ErrSelf      = errors.New("você não pode alterar sua própria role/status nem se excluir")
	ErrLastAdmin = errors.New("não é possível remover o último administrador ativo")
)

type Store struct{ pool *pgxpool.Pool }

func Open(ctx context.Context, url string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, errors.New("DATABASE_URL inválido")
	}
	cfg.MaxConns = 20
	cfg.ConnConfig.RuntimeParams["statement_timeout"] = "5000"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return &Store{pool: pool}, nil
}

func (s *Store) Close() { s.pool.Close() }

func (s *Store) Migrate(ctx context.Context) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// evita corrida entre réplicas subindo ao mesmo tempo
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(7001)"); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, schemaSQL); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

type User struct {
	ID             string
	Email          string
	Name           string
	PasswordHash   string
	Role           string
	Enabled        bool
	FailedAttempts int
	LockedUntil    *time.Time
	CreatedAt      time.Time
	MFAEnabled     bool
}

// HasAdminRole: tem a role ADMIN e está ativo, com ou sem MFA.
func (u *User) HasAdminRole() bool { return u != nil && u.Enabled && u.Role == RoleAdmin }

// IsAdmin é o privilégio EFETIVO de administrador: exige MFA ativo. Todas
// as checagens de permissão usam este método, então um admin sem MFA é
// tratado como usuário comum (falha fechada).
func (u *User) IsAdmin() bool { return u.HasAdminRole() && u.MFAEnabled }

func (u *User) Locked(now time.Time) bool { return u.LockedUntil != nil && u.LockedUntil.After(now) }

const userCols = "id::text, email, name, password_hash, role, enabled, failed_attempts, locked_until, created_at, mfa_enabled"

type rowScanner interface{ Scan(...any) error }

func scanUser(r rowScanner) (*User, error) {
	u := &User{}
	err := r.Scan(&u.ID, &u.Email, &u.Name, &u.PasswordHash, &u.Role, &u.Enabled, &u.FailedAttempts, &u.LockedUntil, &u.CreatedAt, &u.MFAEnabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

func isUniqueViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

// CreateUser nunca recebe role do request: cadastro público é sempre USER.
// Retorna created=false se o e-mail já existe (sem erro, para o handler
// responder igual nos dois casos).
func (s *Store) CreateUser(ctx context.Context, email, name, hash string) (bool, error) {
	tag, err := s.pool.Exec(ctx,
		`INSERT INTO users (email, name, password_hash, role) VALUES ($1, $2, $3, 'USER')
		 ON CONFLICT (email) DO NOTHING`, email, name, hash)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// BootstrapAdmin cria o primeiro admin apenas se não existir nenhum.
func (s *Store) BootstrapAdmin(ctx context.Context, email, name, hash string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(7002)"); err != nil {
		return err
	}
	var n int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM users WHERE role = 'ADMIN'").Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return errors.New("já existe um administrador; bootstrap recusado")
	}
	var id string
	err = tx.QueryRow(ctx,
		`INSERT INTO users (email, name, password_hash, role) VALUES ($1, $2, $3, 'ADMIN') RETURNING id::text`,
		email, name, hash).Scan(&id)
	if isUniqueViolation(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if err := audit(ctx, tx, nil, "bootstrap_admin", &id, "", "ok"); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) UserByEmail(ctx context.Context, email string) (*User, error) {
	return scanUser(s.pool.QueryRow(ctx, "SELECT "+userCols+" FROM users WHERE email = $1", email))
}

func (s *Store) UserByID(ctx context.Context, id string) (*User, error) {
	return scanUser(s.pool.QueryRow(ctx, "SELECT "+userCols+" FROM users WHERE id = $1::uuid", id))
}

func (s *Store) RecordLoginFailure(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE users SET failed_attempts = failed_attempts + 1,
		   locked_until = CASE WHEN failed_attempts + 1 >= $2 THEN now() + make_interval(secs => $3) ELSE locked_until END
		 WHERE id = $1::uuid`, id, MaxFailedLogins, LockDuration.Seconds())
	return err
}

func (s *Store) RecordLoginSuccess(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = $1::uuid", id)
	return err
}

func (s *Store) ListUsers(ctx context.Context, limit, offset int) ([]*User, int, error) {
	var total int
	if err := s.pool.QueryRow(ctx, "SELECT count(*) FROM users").Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.pool.Query(ctx, "SELECT "+userCols+" FROM users ORDER BY created_at, id LIMIT $1 OFFSET $2", limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, u)
	}
	return out, total, rows.Err()
}

// ---------- sessões ----------

type Session struct {
	User *User
	CSRF string
	hash []byte
}

func randToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashToken(t string) []byte {
	h := sha256.Sum256([]byte(t))
	return h[:]
}

// CreateSession devolve o token em claro (vai só para o cookie).
func (s *Store) CreateSession(ctx context.Context, userID string) (string, error) {
	tok, err := randToken()
	if err != nil {
		return "", err
	}
	csrf, err := randToken()
	if err != nil {
		return "", err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx,
		`INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at) VALUES ($1, $2::uuid, $3, now() + make_interval(secs => $4))`,
		hashToken(tok), userID, csrf, SessionAbsolute.Seconds())
	if err != nil {
		return "", err
	}
	// Limita sessões por usuário: impede inflar a tabela com logins em loop.
	_, err = tx.Exec(ctx,
		`DELETE FROM sessions WHERE user_id = $1::uuid AND token_hash NOT IN (
		   SELECT token_hash FROM sessions WHERE user_id = $1::uuid ORDER BY created_at DESC, token_hash LIMIT $2)`,
		userID, MaxSessionsPerUser)
	if err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", err
	}
	return tok, nil
}

// SessionByToken valida expiração absoluta e por inatividade, e só aceita
// usuários ativos. Os dados do usuário vêm sempre do banco.
func (s *Store) SessionByToken(ctx context.Context, tok string) (*Session, error) {
	if len(tok) != 43 {
		return nil, ErrNotFound
	}
	h := hashToken(tok)
	row := s.pool.QueryRow(ctx,
		`UPDATE sessions s SET last_seen = now()
		   FROM users u
		  WHERE s.token_hash = $1 AND u.id = s.user_id AND u.enabled
		    AND s.expires_at > now() AND s.last_seen > now() - make_interval(secs => $2)
		  RETURNING s.csrf_token, u.id::text, u.email, u.name, u.password_hash, u.role, u.enabled,
		            u.failed_attempts, u.locked_until, u.created_at, u.mfa_enabled`, h, SessionIdle.Seconds())
	sess := &Session{User: &User{}, hash: h}
	u := sess.User
	err := row.Scan(&sess.CSRF, &u.ID, &u.Email, &u.Name, &u.PasswordHash, &u.Role, &u.Enabled, &u.FailedAttempts, &u.LockedUntil, &u.CreatedAt, &u.MFAEnabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return sess, nil
}

func (s *Store) DeleteSession(ctx context.Context, tok string) error {
	_, err := s.pool.Exec(ctx, "DELETE FROM sessions WHERE token_hash = $1", hashToken(tok))
	return err
}

func (s *Store) PurgeExpiredSessions(ctx context.Context) error {
	if _, err := s.pool.Exec(ctx, "DELETE FROM sessions WHERE expires_at <= now() OR last_seen <= now() - make_interval(secs => $1)", SessionIdle.Seconds()); err != nil {
		return err
	}
	if _, err := s.pool.Exec(ctx, "DELETE FROM mfa_challenges WHERE expires_at <= now()"); err != nil {
		return err
	}
	_, err := s.pool.Exec(ctx, "UPDATE users SET mfa_pending_secret = NULL, mfa_pending_expires = NULL WHERE mfa_pending_expires <= now()")
	return err
}

// ---------- auditoria ----------

type execer interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

func audit(ctx context.Context, db execer, actor *string, action string, target *string, ip, result string) error {
	_, err := db.Exec(ctx,
		`INSERT INTO audit_log (actor_id, action, target_id, ip, result) VALUES ($1::uuid, $2, $3::uuid, $4, $5)`,
		actor, action, target, ip, result)
	return err
}

func (s *Store) Audit(ctx context.Context, actor *string, action string, target *string, ip, result string) error {
	return audit(ctx, s.pool, actor, action, target, ip, result)
}
