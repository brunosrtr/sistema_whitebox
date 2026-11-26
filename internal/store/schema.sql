-- Schema idempotente. Restrições no banco são a última linha de defesa:
-- mesmo que a aplicação erre, o banco não aceita role inválida nem e-mail
-- duplicado.
CREATE TABLE IF NOT EXISTS users (
    id               uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    email            text        NOT NULL CHECK (length(email) BETWEEN 3 AND 254 AND email = lower(email)),
    name             text        NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
    password_hash    text        NOT NULL,
    role             text        NOT NULL DEFAULT 'USER' CHECK (role IN ('USER', 'ADMIN')),
    enabled          boolean     NOT NULL DEFAULT true,
    failed_attempts  integer     NOT NULL DEFAULT 0,
    locked_until     timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS users_email_uq ON users (email);

-- MFA (TOTP). Os segredos são cifrados pela aplicação (AES-256-GCM, com o
-- ID do usuário como dado associado); o banco nunca vê o segredo em claro.
-- mfa_last_step guarda o último passo de tempo aceito (anti replay).
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_enabled         boolean NOT NULL DEFAULT false;
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_secret          bytea;
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_last_step       bigint  NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_pending_secret  bytea;
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_pending_expires timestamptz;
-- Erros de código MFA seguidos, persistente (sobrevive a restart do app).
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_failed_attempts integer NOT NULL DEFAULT 0;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'users_mfa_consistent') THEN
        ALTER TABLE users ADD CONSTRAINT users_mfa_consistent
            CHECK (NOT mfa_enabled OR mfa_secret IS NOT NULL);
    END IF;
END $$;

-- Desafio de login: existe entre a senha correta e o código MFA. Não é uma
-- sessão: não dá acesso a nada além da tela do código.
CREATE TABLE IF NOT EXISTS mfa_challenges (
    token_hash  bytea       PRIMARY KEY CHECK (length(token_hash) = 32),
    user_id     uuid        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    attempts    integer     NOT NULL DEFAULT 0,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS mfa_challenges_user_idx ON mfa_challenges (user_id);

-- Códigos de recuperação: só o HMAC, de uso único.
CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
    user_id    uuid        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  bytea       NOT NULL CHECK (length(code_hash) = 32),
    used_at    timestamptz,
    PRIMARY KEY (user_id, code_hash)
);

-- Só o hash SHA-256 do token de sessão é guardado: um dump do banco não
-- permite sequestrar sessões.
CREATE TABLE IF NOT EXISTS sessions (
    token_hash  bytea       PRIMARY KEY CHECK (length(token_hash) = 32),
    user_id     uuid        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token  text        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions (user_id);
CREATE INDEX IF NOT EXISTS sessions_expires_idx ON sessions (expires_at);

CREATE TABLE IF NOT EXISTS audit_log (
    id        bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ts        timestamptz NOT NULL DEFAULT now(),
    actor_id  uuid,
    action    text        NOT NULL,
    target_id uuid,
    ip        text,
    result    text        NOT NULL
);

-- Audit log append-only: bloqueia UPDATE/DELETE mesmo para o dono da tabela.
CREATE OR REPLACE FUNCTION audit_log_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_log é somente inserção';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS audit_log_no_change ON audit_log;
CREATE TRIGGER audit_log_no_change BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();

-- Privilégio mínimo. Se o papel app_rw existir (criado pelo init do banco
-- no docker-compose), o app roda com ele e só tem o DML necessário:
--   * não altera schema nem desliga o trigger da auditoria;
--   * não apaga nem altera o audit_log (só INSERT/SELECT);
--   * não troca hash de senha (não há UPDATE em password_hash).
-- As migrações rodam com o dono do schema, num serviço separado.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        REVOKE ALL ON SCHEMA public FROM PUBLIC;
        GRANT USAGE ON SCHEMA public TO app_rw;
        REVOKE ALL ON users, sessions, audit_log, mfa_challenges, mfa_recovery_codes FROM app_rw;
        GRANT SELECT, INSERT, DELETE ON users TO app_rw;
        GRANT UPDATE (name, email, role, enabled, failed_attempts, locked_until, updated_at,
                      mfa_enabled, mfa_secret, mfa_last_step, mfa_pending_secret, mfa_pending_expires,
                      mfa_failed_attempts)
              ON users TO app_rw;
        GRANT SELECT, INSERT, DELETE ON sessions TO app_rw;
        GRANT UPDATE (last_seen) ON sessions TO app_rw;
        GRANT SELECT, INSERT ON audit_log TO app_rw;
        GRANT SELECT, INSERT, DELETE ON mfa_challenges TO app_rw;
        GRANT UPDATE (attempts) ON mfa_challenges TO app_rw;
        GRANT SELECT, INSERT, DELETE ON mfa_recovery_codes TO app_rw;
        GRANT UPDATE (used_at) ON mfa_recovery_codes TO app_rw;
    END IF;
END $$;
