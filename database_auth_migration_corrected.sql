BEGIN;

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS public_login_id BIGINT,
  ADD COLUMN IF NOT EXISTS password_hash TEXT;

CREATE SEQUENCE IF NOT EXISTS users_public_login_id_seq
  START WITH 1000000
  INCREMENT BY 1
  NO MINVALUE
  NO MAXVALUE
  CACHE 1;

-- Move the sequence beyond every public ID already present before assigning
-- IDs to existing users. This makes the migration safe to rerun.
SELECT setval(
  'users_public_login_id_seq',
  GREATEST(COALESCE((SELECT MAX(public_login_id) FROM users), 999999), 999999),
  TRUE
);

UPDATE users
SET public_login_id = nextval('users_public_login_id_seq')
WHERE public_login_id IS NULL;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM users
    WHERE public_login_id < 1000000 OR public_login_id > 9999999
  ) THEN
    RAISE EXCEPTION
      'Migration stopped: one or more public_login_id values are outside the seven-digit range (1000000-9999999).';
  END IF;

  IF EXISTS (
    SELECT public_login_id
    FROM users
    GROUP BY public_login_id
    HAVING COUNT(*) > 1
  ) THEN
    RAISE EXCEPTION
      'Migration stopped: duplicate public_login_id values already exist.';
  END IF;

  IF EXISTS (
    SELECT 1
    FROM users
    WHERE public_login_id IS NULL
  ) THEN
    RAISE EXCEPTION
      'Migration stopped: one or more users still have no public_login_id.';
  END IF;
END $$;

ALTER SEQUENCE users_public_login_id_seq
  OWNED BY users.public_login_id;

ALTER TABLE users
  ALTER COLUMN public_login_id
  SET DEFAULT nextval('users_public_login_id_seq'),
  ALTER COLUMN public_login_id
  SET NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_public_login_id
  ON users(public_login_id);

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conname = 'users_public_login_id_seven_digits'
      AND conrelid = 'users'::regclass
  ) THEN
    ALTER TABLE users
      ADD CONSTRAINT users_public_login_id_seven_digits
      CHECK (public_login_id BETWEEN 1000000 AND 9999999);
  END IF;
END $$;

CREATE TABLE IF NOT EXISTS user_sessions (
  id BIGSERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash CHAR(64) NOT NULL UNIQUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_user_sessions_user_id
  ON user_sessions(user_id);

CREATE INDEX IF NOT EXISTS idx_user_sessions_expires_at
  ON user_sessions(expires_at);

COMMIT;
