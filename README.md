# AHMEX — Global Cyber Threat Intelligence & Digital Safety

**Intelligence. Security. Awareness.**

AHMEX unifies global public cyber threat intelligence, responsible digital footprint exposure assessment, and interactive cybersecurity education in one cohesive workspace.

## Core Modules

1. **Global ThreatMap (`/threatmap` & `/threats`)**
   - Interactive MapLibre GL JS global visualization with clustering, categorized threat layers, and documented relationship arcs.
   - Multi-dimensional filtering (category, severity, region, time period, custom date range, source, verification status) and historical timeline slider.
   - Server-side adapters for **CISA Known Exploited Vulnerabilities (KEV)**, **abuse.ch URLhaus**, **AlienVault OTX** (optional key), and **AbuseIPDB** (optional key), with TTL caching and explicit `Live` vs `Demonstration` labeling.
   - Grounded AI incident summaries via server-side Gemini integration (`@google/genai`).

2. **Digital Footprint Intelligence (`/footprint`)**
   - **Authorized Domain Exposure Analysis**: Live DNS (`A`, `AAAA`, `MX`, `TXT` SPF/DMARC, `NS`, `CAA`), TLS certificate inspection, HTTP hardening headers, and Certificate Transparency (`crt.sh`) subdomain lookup—protected by strict SSRF guards blocking private, loopback, and cloud metadata targets.
   - **Public Username Exposure Check**: Queries official public developer/community endpoints without bypassing auth or CAPTCHAs.
   - **Email Domain Posture & Privacy Assessment**: 0–100 weighted exposure scoring, saved account reports (`/reports`), and client-side PDF export.

3. **SafeClick Academy (`/academy`, `/academy/learn`, `/academy/phishing-lab`, `/academy/quiz`)**
   - 12 structured cybersecurity learning modules with quick checks.
   - Interactive Phishing Awareness Lab using synthetic `example.com` / `example.org` scenarios.
   - Scam Message Analyzer combining deterministic rule-based inspection with optional Gemini educational explanations.
   - Difficulty-tiered quizzes with score tracking and achievement badges.

## Environment Variables

Copy `.env.example` to `.env` for local or production configuration:

- `GEMINI_API_KEY`: Enables server-side Gemini AI explanations (`gemini-4-hydrogen`).
- `OTX_API_KEY`: Optional AlienVault OTX API key.
- `ABUSEIPDB_API_KEY`: Optional AbuseIPDB API key.
- `THREAT_DATA_CACHE_TTL`: Threat feed cache duration in seconds (default `900`).
- `SESSION_SECRET`: Signing key for server-issued Bearer session tokens.
- `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`: Optional Supabase credentials (complete schema & RLS policies included in `supabase/migrations/001_initial_schema.sql`; server uses atomic local persistence when Supabase keys are unset).

## Running & Testing

```bash
npm install
npm run dev        # Runs Express + Vite full-stack server on port 3000
npm run lint       # TypeScript type-check
npm run build      # Production frontend bundle
npm start          # Production Node server
npx --yes tsx --test src/utils/ahmex.test.ts
```
