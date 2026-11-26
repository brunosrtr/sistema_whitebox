package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Operações administrativas. A permissão é verificada AQUI, dentro da
// transação, relendo a role do ator no banco: mesmo que um handler esqueça
// o middleware, a operação falha. (Defesa em profundidade.)

type UserUpdate struct {
	Name    string
	Email   string
	Role    string
	Enabled bool
}

const adminLock = 7003 // serializa operações que podem remover admins

func lockAndCheckActor(ctx context.Context, tx pgx.Tx, actorID string) error {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", adminLock); err != nil {
		return err
	}
	var role string
	var enabled, mfa bool
	err := tx.QueryRow(ctx, "SELECT role, enabled, mfa_enabled FROM users WHERE id = $1::uuid", actorID).Scan(&role, &enabled, &mfa)
	// Admin efetivo = role ADMIN + conta ativa + MFA ativo, conferido no banco.
	if err == pgx.ErrNoRows || (err == nil && (role != RoleAdmin || !enabled || !mfa)) {
		return ErrForbidden
	}
	return err
}

func targetForUpdate(ctx context.Context, tx pgx.Tx, id string) (*User, error) {
	return scanUser(tx.QueryRow(ctx, "SELECT "+userCols+" FROM users WHERE id = $1::uuid FOR UPDATE", id))
}

func otherActiveAdmins(ctx context.Context, tx pgx.Tx, id string) (int, error) {
	var n int
	err := tx.QueryRow(ctx, "SELECT count(*) FROM users WHERE role = 'ADMIN' AND enabled AND id <> $1::uuid", id).Scan(&n)
	return n, err
}

func (s *Store) AdminUpdateUser(ctx context.Context, actorID, targetID, ip string, up UserUpdate) error {
	if up.Role != RoleUser && up.Role != RoleAdmin {
		return ErrForbidden
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if err := lockAndCheckActor(ctx, tx, actorID); err != nil {
		return err
	}
	cur, err := targetForUpdate(ctx, tx, targetID)
	if err != nil {
		return err
	}
	privChanged := cur.Role != up.Role || cur.Enabled != up.Enabled
	if privChanged && actorID == targetID {
		return ErrSelf
	}
	losesAdmin := cur.Role == RoleAdmin && cur.Enabled && (up.Role != RoleAdmin || !up.Enabled)
	if losesAdmin {
		n, err := otherActiveAdmins(ctx, tx, targetID)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrLastAdmin
		}
	}

	_, err = tx.Exec(ctx,
		`UPDATE users SET name = $2, email = $3, role = $4, enabled = $5, updated_at = now() WHERE id = $1::uuid`,
		targetID, up.Name, up.Email, up.Role, up.Enabled)
	if isUniqueViolation(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	// Mudança de privilégio ou e-mail encerra as sessões do alvo.
	if privChanged || cur.Email != up.Email {
		if _, err := tx.Exec(ctx, "DELETE FROM sessions WHERE user_id = $1::uuid", targetID); err != nil {
			return err
		}
	}
	action := "admin_update_user"
	if cur.Role != up.Role {
		action = "admin_change_role_" + up.Role
	}
	if err := audit(ctx, tx, &actorID, action, &targetID, ip, "ok"); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) AdminDeleteUser(ctx context.Context, actorID, targetID, ip string) error {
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
	cur, err := targetForUpdate(ctx, tx, targetID)
	if err != nil {
		return err
	}
	if cur.Role == RoleAdmin && cur.Enabled {
		n, err := otherActiveAdmins(ctx, tx, targetID)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrLastAdmin
		}
	}
	if _, err := tx.Exec(ctx, "DELETE FROM users WHERE id = $1::uuid", targetID); err != nil {
		return err
	}
	// audit_log não tem FK: o id do excluído fica registrado.
	if err := audit(ctx, tx, &actorID, "admin_delete_user", &targetID, ip, "ok"); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
