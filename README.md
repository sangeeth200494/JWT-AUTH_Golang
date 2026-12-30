# JWT Auth — Go Backend

A production-minded authentication service in **Go**: registration, login,
HttpOnly-cookie sessions, password reset by email code, and instant token
revocation — with a small web UI, PostgreSQL storage, Docker, tests, and CI/CD.

Built to show real backend engineering: security first, then clean structure.

## Highlights

- **Secure passwords** — bcrypt hashing, 8–72 character policy with letter + number
- **JWT sessions** — HS512 tokens in HttpOnly cookies (also Bearer for API clients)
- **Instant revocation** — logout kills the token server-side; password reset
  kills every old session on all devices
- **Brute-force protection** — account locks after 5 failed logins; password
  reset unlocks it. Unknown-email and wrong-password logins take the same
  time, so registered emails cannot be guessed by timing
- **Password reset flow** — 6-digit email code, hashed at rest, 10-minute
  expiry, 5 attempts max, resend cooldown and send limits
- **Hardened API** — mass-assignment-safe request DTOs, CORS origin
  allowlist, body-size limits, unknown-field rejection, profile access
  limited to the owner or a `super_admin`
- **Role-based access control** — roles are `user`, `manager`, and
  `super_admin`. The very first registered account automatically becomes
  `super_admin`; only `super_admin` can fetch all users, create users with
  assigned roles, update users, toggle `active` / `deactive` status, or delete
  users. Both `manager` and `user` have standard user access only.
- **Fails closed** — the server refuses to start without a strong
  `JWT_SECRET` (32+ characters); demo tokens exist only behind an explicit
  local-dev flag
- **Efficient data layer** — one shared PostgreSQL connection pool,
  migrations run once at startup

## Tech stack

| Area | Choice |
|---|---|
| Language | Go 1.26 |
| Router | Gorilla Mux |
| Database | PostgreSQL 16 + GORM |
| Auth | golang-jwt v5, bcrypt |
| Frontend | Vanilla HTML/CSS/JS served by Go |
| DevOps | Docker Compose, GitHub Actions CI/CD, branch protection |

## Quick start

```bash
git clone https://github.com/sangeeth200494/JWT-AUTH_Golang.git
cd JWT-AUTH_Golang

cp .env.example .env            # set DB_PASSWORD and a 32+ character JWT_SECRET
docker compose up -d --build    # PostgreSQL on :5433 + Go API/UI on :4000
```

To run the Go server directly on your host instead of in Docker, point `.env` at `DB_PORT=5433` (or your local PostgreSQL on `5432`) and run `go run .`.

Open <http://localhost:4000> — register, sign in, view the session dashboard,
try the forgot-password flow. With `MAIL_MODE=log`, the reset code is printed
in the server terminal (`docker logs jwt_auth_app`) instead of emailed.

## Configuration

| Variable | Purpose |
|---|---|
| `DB_HOST` / `DB_PORT` / `DB_NAME` / `DB_USER` / `DB_PASSWORD` | PostgreSQL connection |
| `DB_SSLMODE` | `disable` locally, `require` in production |
| `JWT_SECRET` | Signing secret, **minimum 32 characters** |
| `ALLOWED_ORIGINS` | Comma-separated CORS allowlist (localhost is built in) |
| `ENABLE_DEMO_TOKEN` | `true` only for local demos; never in production |
| `MAIL_MODE` | `log` for local testing, `smtp` for real email |
| `SMTP_HOST` / `SMTP_PORT` / `SMTP_USER` / `SMTP_PASSWORD` / `SMTP_FROM` | SMTP delivery (Brevo free tier works: `smtp-relay.brevo.com:587`) |

## API

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/api/v1/auth/bootstrap-status` | — | Check if the first `super_admin` still needs to be created |
| `POST` | `/users` | — | Register (first account becomes `super_admin`; all later signups are `user`) |
| `POST` | `/login` | — | Login, sets HttpOnly session cookie (blocks `deactive` accounts) |
| `POST` | `/logout` | Cookie/Bearer | Logout and revoke the token |
| `GET` | `/api/v1/auth/session` | Cookie/Bearer | Session metadata (masked token only, live role/status) |
| `GET` | `/protected` | Cookie/Bearer | Example protected route |
| `GET` | `/users/{id}` | Self or `super_admin` | View a profile |
| `GET` | `/users` or `/admin/users` | `super_admin` | List/search/filter all users with role/status summary |
| `POST` | `/admin/users` | `super_admin` | Create a new user and assign role (`user`, `manager`, `super_admin`) |
| `PUT` / `PATCH` | `/admin/users/{id}` | `super_admin` | Update user profile, role, and/or status |
| `PUT` / `PATCH` | `/admin/users/{id}/status` | `super_admin` | Change user status between `active` and `deactive` |
| `PUT` / `PATCH` | `/admin/users/{id}/role` | `super_admin` | Assign user role (`user`, `manager`, `super_admin`) |
| `DELETE` | `/admin/users/{id}` | `super_admin` | Permanently delete a user (blocks self/last super admin deletion) |
| `POST` | `/forgot-password` | — | Email a 6-digit reset code |
| `POST` | `/forgot-password/verify` | — | Verify code, get a reset token |
| `POST` | `/forgot-password/reset` | Reset token | Set a new password, revoke old sessions |
| `GET` | `/Home` | — | Health / welcome check |

## Project structure

```
main.go              routes, CORS, static UI
login/               login, logout, session, protected handlers
user-handlers/       registration and profile
passwordreset/       email-code reset flow
middleware/          JWT auth + revocation checks
helpers/             token creation/verification, password hashing
database/            shared connection pool + migrations
models/              user model and API response shape
static/              web UI (login, register, dashboard, reset)
tests/               session and frontend security tests
```

## Observability & Load Testing (Grafana + Prometheus + k6)

Running `docker compose up -d --build` also launches Prometheus and Grafana with a pre-built **JWT Auth — Capacity & Load Testing** dashboard:

| Service | URL | Notes |
|---|---|---|
| Go API & Web UI | <http://localhost:4000> | Exposes `/metrics` for Prometheus |
| Grafana Dashboard | <http://localhost:3001> | Default login: `admin` / `admin` (set `GRAFANA_ADMIN_USER`/`GRAFANA_ADMIN_PASSWORD` in `.env`). Opens straight to **JWT Auth — Capacity & Load Testing** |
| Prometheus | <http://localhost:9090> | Scrapes `app:4000/metrics` every 5s |

To send thousands of concurrent requests and watch RPS, p50/p95/p99 latency, error rate, DB pool contention, CPU, memory, and goroutines live in Grafana:

```bash
docker compose --profile loadtest run --rm k6
```

Customize load intensity with environment variables:

```powershell
$env:PEAK_VUS=250; $env:HOLD_DURATION="45s"; docker compose --profile loadtest run --rm k6
```

## Tests and quality gates

```bash
go vet ./...
go test ./...
```

Pull requests to `main`/`dev` run GitHub Actions CI: gofmt check, `go vet`,
tests with the race detector, and a build check. `main` is branch-protected —
no direct pushes, review plus green CI required. Merges to `main` trigger the
CD workflow, which re-validates and builds the release binary.

## Security notes

- Tokens carry `iat`, `exp`, and a unique `jti`; tokens without expiry are rejected
- Revoked token IDs are stored until their natural expiry, then cleaned up
- The raw JWT is never shown in the dashboard — only a masked form
- Registration cannot set `role`, `status`, or `id`; the server owns those fields

## Roadmap

- Refresh-token rotation with reuse detection
- Rate limiting per IP on auth endpoints
- Email verification and optional two-factor authentication
- Structured logging and request IDs

## Author

**Sangeeth Jayaraj** — Backend Software Engineer (Go)
[GitHub](https://github.com/sangeeth200494) ·
[LinkedIn](https://www.linkedin.com/in/sangeeth-v-v-532127236/)

## License

MIT

## Real email for password reset (Brevo, free)

1. Create a free account at brevo.com (300 emails/day, free forever).
2. Verify a sender: **Senders & IP → Senders → Add a sender** (your email), and click the confirmation link Brevo mails you.
3. Create an SMTP key: **SMTP & API → SMTP → Generate a new SMTP key**.
4. Set in `.env` (never commit real values):

```env
MAIL_MODE=smtp
SMTP_HOST=smtp-relay.brevo.com
SMTP_PORT=587
SMTP_USER=<your Brevo login email>
SMTP_PASSWORD=<your Brevo SMTP key>
SMTP_FROM=<your verified sender email>
```

Sending is TLS-only (STARTTLS required, TLS 1.2+), with 10s connect / 30s total timeouts so a slow mail server cannot hang requests. Codes are 6 digits, hashed at rest, expire in 10 minutes, max 5 verify attempts, max 3 sends per 15 minutes.
