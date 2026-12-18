# VaultGuard

VaultGuard is a cloud-synced Chrome (Manifest V3) password manager extension with client-side encryption and real-time breach auditing powered by the Have I Been Pwned (HIBP) API.

## Screenshots
### Extension Popup (Safe & Breached Logins)
<img src="docs/screenshots/vault-popup.png" alt="VaultGuard popup showing safe and breached password cards" width="380" />

### Zero-Knowledge Storage in PostgreSQL
![pgAdmin showing encrypted_password ciphertext](docs/screenshots/pgadmin-ciphertext.png)

## Tech Stack
- **Extension (Frontend):** HTML5, CSS3, Vanilla JavaScript (ES Modules), Chrome Extensions Manifest V3, Web Crypto API
- **Backend:** Node.js, Express.js, `jsonwebtoken` (JWT), `bcryptjs`, `cors`, `dotenv`
- **Database:** PostgreSQL (`pg`)
- **Breach Check:** Have I Been Pwned Pwned Passwords Range API (k-Anonymity)

## Architecture
- **Extension Popup** (`extension/`) → HTTP/JSON + JWT Bearer Token → **Express REST API** (`backend/server.js`) → **PostgreSQL** (`users`, `passwords`)
- **Extension Popup** → First 5 hex characters of SHA-1 hash only → **HIBP API** (`api.pwnedpasswords.com/range/<prefix>`)

## Security Design
- **Split Key Derivation:** The master password runs through PBKDF2-SHA256 (210,000 iterations) with email-bound salts to derive two independent 256-bit keys:
  - `authKey`: Sent to the server for authentication and stored as a `bcrypt` hash.
  - `encKey`: Stays strictly inside the browser to encrypt/decrypt vault entries.
- **Zero-Knowledge Storage:** Passwords are encrypted client-side with AES-256-GCM using a fresh random 12-byte IV per entry; only Base64-encoded ciphertext (`IV + ciphertext + auth tag`) is stored in PostgreSQL.
- **Privacy-Preserving Breach Checks:** SHA-1 is calculated locally; only the first 5 characters leave the browser with `Add-Padding: true`, and suffix matching runs locally.
- **Session & Data Isolation:** The JWT and `encKey` live in `chrome.storage.session` (memory only, cleared when Chrome closes). All SQL queries use parameterized placeholders (`$1`, `$2`, ...) scoped by `user_id` extracted from the verified JWT. UI rendering uses safe DOM creation and `textContent`.

## Folder Structure
```text
VaultGuard/
├── backend/
│   ├── .env.example      # Sample environment variables
│   ├── db.js             # PostgreSQL connection pool
│   ├── package.json      # Backend dependencies & scripts
│   ├── schema.sql        # Database table definitions
│   └── server.js         # Express API (auth + vault CRUD + breach update)
├── docs/
│   └── screenshots/      # Popup and database screenshots
├── extension/
│   ├── manifest.json     # Chrome Manifest V3 configuration
│   ├── popup/
│   │   ├── popup.html    # Extension popup markup
│   │   ├── popup.css     # Theme & layout (supports dark mode)
│   │   └── popup.js      # UI state, rendering & event wiring
│   └── utils/
│       ├── api.js        # Backend fetch wrapper & session storage helper
│       ├── crypto.js     # PBKDF2, AES-256-GCM & password generator
│       └── hibp.js       # Local SHA-1 & k-Anonymity breach check
└── README.md