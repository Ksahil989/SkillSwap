BEGIN;

CREATE SEQUENCE IF NOT EXISTS users_public_login_id_seq
  START WITH 1000000
  INCREMENT BY 1;

CREATE TABLE IF NOT EXISTS users (
  id SERIAL PRIMARY KEY,
  public_login_id BIGINT NOT NULL UNIQUE DEFAULT nextval('users_public_login_id_seq'),
  name VARCHAR(100) NOT NULL,
  email VARCHAR(150) UNIQUE,
  bio TEXT,
  skills_offered TEXT[] NOT NULL DEFAULT '{}',
  skills_wanted TEXT[] NOT NULL DEFAULT '{}',
  category VARCHAR(50) DEFAULT 'Tech',
  password_hash TEXT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT users_public_login_id_seven_digits CHECK (public_login_id BETWEEN 1000000 AND 9999999)
);

ALTER SEQUENCE users_public_login_id_seq OWNED BY users.public_login_id;

CREATE TABLE IF NOT EXISTS user_sessions (
  id BIGSERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash CHAR(64) NOT NULL UNIQUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_user_sessions_user_id ON user_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_user_sessions_expires_at ON user_sessions(expires_at);

CREATE TABLE IF NOT EXISTS proposals (
  id SERIAL PRIMARY KEY,
  sender_id INT REFERENCES users(id) ON DELETE CASCADE,
  receiver_id INT REFERENCES users(id) ON DELETE CASCADE,
  message TEXT NOT NULL,
  status VARCHAR(20) DEFAULT 'PENDING',
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS community_requests (
  id SERIAL PRIMARY KEY,
  user_id INT REFERENCES users(id) ON DELETE CASCADE,
  title VARCHAR(150) NOT NULL,
  description TEXT NOT NULL,
  skills_offered TEXT[] NOT NULL,
  skills_wanted TEXT[] NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS messages (
  id SERIAL PRIMARY KEY,
  sender_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  receiver_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  message_text TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  is_read BOOLEAN NOT NULL DEFAULT FALSE
);

COMMIT;
