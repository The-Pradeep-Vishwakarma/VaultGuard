# VaultGuard: cloud-synced password manager extension with real-time breach auditing

Chrome (Manifest V3) extension + Node/Express REST API + PostgreSQL.

## Architecture
Extension popup (vanilla JS) --HTTPS/JSON + JWT--> Express API --pg--> PostgreSQL
Extension popup --5-char SHA-1 prefix only--> api.pwnedpasswords.com (k-Anonymity)

## Security design
- Master password -> PBKDF2-SHA256 (210k iterations) -> two independent keys:
  `authKey` (sent to server, bcrypt-hashed there) and `encKey` (never leaves the device).
- Vault passwords encrypted with AES-256-GCM in the browser; the database stores only ciphertext.
- Breach check: SHA-1 computed locally, only the first 5 hex chars are sent, matching done locally.
- Session (JWT + key) kept in `chrome.storage.session` (memory only, cleared on browser close).
- All SQL is parameterised; every query is scoped by `user_id`; UI uses textContent (no XSS).

## Run
1. `psql` / pgAdmin: create database `vaultguard`, run `backend/schema.sql`
2. `cd backend && copy .env.example .env` (edit values), `npm install`, `npm start`
3. Chrome -> `chrome://extensions` -> Developer mode -> Load unpacked -> select `extension/`

## Known limitations / future work
Titles, usernames and URLs are stored unencrypted (needed for search); no password recovery
(lose the master password = lose the data, by design); HTTPS + CORS allow-list needed in production;
rate limiting; browser autofill via content script.
