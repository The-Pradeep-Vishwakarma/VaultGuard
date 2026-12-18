DROP TABLE IF EXISTS passwords;
DROP TABLE IF EXISTS users;

CREATE TABLE users (
  id SERIAL PRIMARY KEY,
  email VARCHAR(255) UNIQUE NOT NULL,
  auth_hash VARCHAR(255) NOT NULL,          -- bcrypt hash of a client-derived key, never the master password
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE passwords (
  id SERIAL PRIMARY KEY,
  user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title VARCHAR(255) NOT NULL,
  username VARCHAR(255) NOT NULL,
  encrypted_password TEXT NOT NULL,         -- AES-256-GCM ciphertext (base64: iv + data)
  url VARCHAR(500) NOT NULL,
  is_compromised BOOLEAN DEFAULT FALSE,
  breach_count INT DEFAULT 0,
  last_checked TIMESTAMP,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_passwords_user ON passwords(user_id);
