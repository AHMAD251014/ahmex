# AHMEX Production Deployment Guide (Vercel Frontend + Render Backend + Brevo SMTP)

## 1. Repository & Backend Structure
AHMEX uses a single full-stack repository — **no duplicate backend**:
- `server.ts` — Express server entry point (listens on `0.0.0.0:$PORT`, serves `/api/*` and built `dist/` in production).
- `server/routes/` — `auth.ts`, `threats.ts`, `footprint.ts`, `academy.ts`, `ai.ts`.
- `server/services/` — `threatAdapters.ts`, `footprintAnalyzer.ts`, `geminiService.ts`, `emailService.ts` (Brevo SMTP via Nodemailer).
- `server/middleware/` — `auth.ts` (HMAC sessions, Bearer/cookie, CORS allowlist, `jti` revocation), `rateLimit.ts`.
- `server/db/store.ts` — Atomic local JSON persistence at `server/data/ahmex-db.json` (Supabase schema in `supabase/migrations/001_initial_schema.sql` is a blueprint only; runtime auth/data is handled by this Node.js backend).
- `src/` — React + Vite frontend (`vercel.json` handles SPA deep-link rewrites).

## 2. Render Service Creation (Persistent Node.js Backend)
1. Push the latest commit to GitHub.
2. In Render Dashboard, select **New → Blueprint** and connect this repository (reads `render.yaml`), **or** create a **Web Service** manually with **Docker** runtime pointing to `Dockerfile`.
3. Note the **persistent disk** configured at mount path `/app/server/data` (1 GB). This preserves registered accounts, saved reports, and assessments across restarts and redeploys.

## 3. Root Directory, Build Command & Start Command
- **Root Directory**: *(leave blank / repository root `.`)*
- **Docker mode (recommended via `render.yaml` / `Dockerfile`)**:
  - Runtime: `Docker` (pins `node:22-slim`)
  - Image build runs `npm install --no-audit --no-fund && npm run build`
  - Start command (`CMD`): `npm start` (`node server.ts`)
- **Native Node mode (alternative)**:
  - Node version: **`>=22.6.0`** (declared in `package.json` `engines.node`)
  - Build command: `npm install && npm run build`
  - Start command: `NODE_ENV=production npm start`
  - Disk mount path: `<project-root>/server/data`

## 4. Backend Environment Variables (Render)
Set these in **Render → Service → Environment**:

| Variable | Value / Notes |
| --- | --- |
| `NODE_ENV` | `production` |
| `ALLOWED_ORIGINS` | `https://ahmex-chi.vercel.app` (comma-separated if adding extra exact origins; no trailing slash) |
| `SESSION_SECRET` | Auto-generated in `render.yaml` (or random 32+ char string via `openssl rand -hex 32`) |
| `APP_URL` | Your actual deployed Render backend URL (no trailing slash — copy after first deploy) |
| `THREAT_DATA_CACHE_TTL` | `900` (optional; default 15 minutes) |
| `SMTP_HOST` | `smtp-relay.brevo.com` |
| `SMTP_PORT` | `587` (STARTTLS; port `465` uses SMTPS automatically) |
| `SMTP_USER` | Your Brevo SMTP login (from Brevo → SMTP & API → SMTP tab) |
| `SMTP_PASSWORD` | Your Brevo SMTP key (server-side secret only) |
| `SMTP_FROM_EMAIL` | A verified sender email address in Brevo |
| `GEMINI_API_KEY` | Optional — enables AI summaries (`gemini-4-hydrogen`) |
| `OTX_API_KEY` | Optional — AlienVault OTX feed/lookups |
| `ABUSEIPDB_API_KEY` | Optional — AbuseIPDB IP reputation |
| `ABUSECH_AUTH_KEY` | Optional — URLhaus / ThreatFox / MalwareBazaar |
| `HIBP_API_KEY` | Optional — free XposedOrNot email breach API works by default |

`PORT` is injected automatically by Render (`server.ts` binds `0.0.0.0:$PORT`).

## 5. Brevo SMTP Setup
1. Sign in to Brevo → **Senders, Domains & Dedicated IPs → Senders** and verify the sender address you will put in `SMTP_FROM_EMAIL`.
2. Go to **SMTP & API → SMTP** tab and copy:
   - Server: `smtp-relay.brevo.com` → `SMTP_HOST`
   - Port: `587` → `SMTP_PORT`
   - Login: → `SMTP_USER`
   - SMTP Key (generate a new key if needed): → `SMTP_PASSWORD`
3. Save these exclusively in Render's Environment tab — **never** commit them to Git or put them in `VITE_*` variables.

## 6. Vercel Frontend Environment Variable (`https://ahmex-chi.vercel.app`)
1. Copy the live HTTPS URL assigned by Render (e.g., from Render's service header — do not guess or add a trailing slash).
2. In **Vercel → Project Settings → Environment Variables**, add:
   - Name: `VITE_API_BASE_URL`
   - Value: `<your-actual-render-service-url>` (public origin URL only — no secrets)
   - Scope: Production (and Preview if testing preview branches)

## 7. Deployment & Redeployment
1. Deploy Render first and wait for the health check (`/api/health`) to turn green.
2. Set `APP_URL` on Render to the live Render URL (if not already set) and save.
3. Set `VITE_API_BASE_URL` on Vercel to that exact Render URL.
4. Trigger a **Redeploy** on Vercel so Vite bundles the new `VITE_API_BASE_URL` into the client build and applies `vercel.json` SPA rewrites.

## 8. Backend Health Verification
Run against your live Render URL:
```bash
curl -i https://<your-actual-render-url>/api/health
```
Confirm HTTP `200`, `subsystems.backend: "BACKEND ONLINE"`, `subsystems.auth.persistentSessionSecret: "CONFIGURED"`, and `subsystems.email.status: "CONFIGURED"` (no credentials are ever returned).

Check CORS preflight from Vercel origin:
```bash
curl -i -X OPTIONS https://<your-actual-render-url>/api/auth/login \
  -H "Origin: https://ahmex-chi.vercel.app" \
  -H "Access-Control-Request-Method: POST"
```
Confirm HTTP `204` and `Access-Control-Allow-Origin: https://ahmex-chi.vercel.app`.

## 9. Email Delivery Testing (After Deploying Render + Brevo)
1. **Email verification**: Register a new account with a real inbox you control on `https://ahmex-chi.vercel.app/register`. Confirm the toast says to check your inbox, open the verification email link (`/verify-email?email=...&token=...`), and verify it displays *"Your email address has been verified."*
2. **Password reset**: Go to `https://ahmex-chi.vercel.app/login` → **Forgot password?**, submit the email address, confirm the cyan notice appears (not amber), open the link from Brevo (`/reset-password?email=...&token=...`), set a new password, and sign in with the new password.
3. **Verify Regional Monitor**: Open `https://ahmex-chi.vercel.app/regional` and confirm live records load, health counters show provider status, and authenticated **Manual Sync** succeeds.
4. **Logs**: Check Render logs for `[email] SMTP accepted ...` (recipient is masked as `a***@domain.com`; no tokens or passwords are ever logged).
