# 🛡 CyberShield AI 2.0 — Cybersecurity Intelligence Platform

CyberShield AI analyses suspicious **messages, screenshots, URLs, QR codes, payment IDs and multi-evidence cases**
by combining a trained ML model, transparent rules, optional Google Gemini analysis, real threat-intelligence
databases (VirusTotal, Google Safe Browsing, URLhaus, OpenPhish, RDAP) and automatic **PDF security reports**.

**Design rule: nothing is faked.** If an API key is missing, a service is down or a check is rate-limited, the UI and
the report say so ("Not configured", "Check failed"). "Not listed" in a database is never shown as "safe".
Model predictions, unverified AI opinions and confirmed threat-intel listings are labelled separately everywhere.

## What's new in 2.0

| # | Feature | Where |
|---|---|---|
| 1 | **Website Intelligence** – VirusTotal, Safe Browsing, URLhaus, OpenPhish, domain age (RDAP), brand impersonation / typosquat / punycode, safe redirect tracing, TLS certificate, score with a reason for every point | *More Features → Website Intelligence*, Home → URL |
| 2 | **AI scam analysis** – ML + rules first, Gemini second; highlighted suspicious sentences with reasons; phone / URL / e-mail / UPI / bank-account extraction | Home → Message / Screenshot |
| 3 | **Scam Investigation** – many pieces of evidence, OCR, entity linking, interactive React Flow graph, patterns, per-item drill-down | *More Features → Scam Investigation* |
| 4 | **QR Code Scanner** – OpenCV decode; URL → URL intelligence; UPI → format/payee/amount analysis; never opens or pays | *More Features → QR Code Scanner* |
| 5 | **Live Threat Intelligence dashboard** – OpenPhish + URLhaus feeds, filters, timeline, categories, techniques, hosting-country heatmap, auto-refresh with rate limits | *Threat Intel*, *Threat Heatmap* |
| 6 | **Automated PDF reports** – generated after every analysis; 7 sections; CyberShield branding; download from any result or from History | every result page |

Existing pages (Home, History, Profile, Training, Education, Tactic Detection …) keep their look and behaviour.

## Setup

```bash
# --- backend ---
cd backend
python -m venv venv && source venv/bin/activate       # optional
pip install -r requirements.txt
# OCR needs the Tesseract binary:  sudo apt install tesseract-ocr   |  brew install tesseract
cp .env.example .env        # then add your API keys (all optional - features degrade honestly without them)
python ml/train_model.py    # retrains the model with your scikit-learn version (recommended after upgrading)
uvicorn main:app --reload --port 8000

# --- frontend ---
cd frontend
npm install
npm run dev                 # http://localhost:5173  (proxies /api to :8000)
```

### API keys (backend/.env – never put keys in the frontend)

| Variable | Used for | Where to get it |
|---|---|---|
| `VIRUSTOTAL_API_KEY` | URL reputation (free tier: 4 req/min – rate limited + cached for you) | virustotal.com |
| `GOOGLE_SAFE_BROWSING_API_KEY` | phishing / malware lists | Google Cloud Console → Safe Browsing API |
| `GEMINI_API_KEY`, `GEMINI_MODEL` | contextual AI analysis | aistudio.google.com |
| `URLHAUS_AUTH_KEY` | URLhaus lookups and the malware half of the live feed (free) | auth.abuse.ch |
| `ALLOW_ACTIVE_URL_PROBING` | `false` = CyberShield never contacts a submitted site | – |
| `INTEL_*`, `ENABLE_GEOLOCATION` | feed refresh interval / minimum gap / hosting-country lookup | – |

OpenPhish (public feed) and RDAP (domain age) need no key. Run `GET /api/system/status` to see which integrations are active.

## Safety model

* **Sites are never opened or rendered.** Reputation lookups are passive. Redirect tracing sends `HEAD`/body-less requests with
  redirects disabled and discards the connection before reading any body; it only runs for URL shorteners or when the user ticks
  "Allow CyberShield to contact the site". Every hop passes an SSRF guard (private/loopback/link-local/reserved addresses are refused).
  Residual risk: DNS is resolved, then the HTTP library connects – run the backend in a network-isolated environment in production.
* **QR codes are only decoded.** No link is opened, no number dialled, no payment started.
* **LLM output is untrusted.** The message is delimited as data, the JSON is validated, categories are whitelisted, and any quoted
  sentence that is not literally in the original message is dropped. It contributes at most 25 % of the score and is labelled unverified.
* **Relationships ≠ proof.** Evidence is "linked by a shared indicator" only; every edge and report repeats that this does not show a common offender.
* **Secrets** are read from the environment, redacted from error text, sent to Google in headers (not URLs) and never returned by the API.
* **Reports defang URLs** (`hxxp`, `[.]`).

## Risk scale (identical everywhere)

0–30 Low · 31–60 Medium · 61–85 High · 86–100 Critical. A confirmed threat-intelligence listing sets a floor of 90.

## API (new / changed)

| Endpoint | Purpose |
|---|---|
| `POST /api/analyze/message` | ML + rules + link intel + Gemini, highlights, entities |
| `POST /api/analyze/url` `{url, active}` | full website intelligence report |
| `POST /api/analyze/screenshot` | OCR → message pipeline |
| `POST /api/analyze/qr` (multipart) | QR decode + analysis |
| `POST /api/analyze/payment` | UPI / payment-link analysis |
| `POST /api/investigations` (multipart: `items` JSON, `files[]`) | multi-evidence investigation + graph |
| `GET /api/intel/summary?days&category&severity&source` · `POST /api/intel/refresh` | live dashboard data |
| `GET /api/reports/{analysis_id}/pdf` | PDF report (auto-generated after every analysis; rebuilt for old history) |
| `GET /api/system/status` | which integrations are configured |
| `GET /api/risk-over-time` | now **real** (your own analyses), no longer random |

Existing endpoints keep their paths and fields; new fields are additive.

## Tests

```bash
cd backend && pytest -q      # 20 tests; external APIs are mocked, so they run offline
```

## Honest limitations

* The ML model is trained on a ~50-row sample dataset (`dataset/scam_dataset.csv`). `train_model.py` now reports 5-fold cross-validation
  and saves `model_meta.json`, but real accuracy needs a larger licensed corpus.
* No public reputation registry exists for **UPI IDs or phone numbers**; they are checked for format/wording and for repetition across
  *your own* evidence only.
* Heatmap location = hosting country of the malicious server (DNS + ip-api.com, free/non-commercial tier), not attacker or victim location.
  There is no live public source for India state-level scam statistics, so the old state chart (demo data) was removed.
* Gemini, VirusTotal, Safe Browsing and URLhaus integrations were written against the providers' documented REST APIs and tested with
  mocked responses; run them once with your own keys to confirm.
* Audio analysis, **Scam Chain**, **Scam DNA** and **AI-Generated detection** pages are unchanged from v1 (static/heuristic illustrations, labelled as samples).
* PDF reports use DejaVu Sans; characters outside it (e.g. Devanagari from OCR) print as “?”.
* SQLite is fine for a single user; for multi-user deployment move to PostgreSQL and add authentication.

---

## Original v1 notes

## 1. Project Structure

```
cybershield-ai/
├── backend/
│   ├── main.py                # FastAPI app entrypoint
│   ├── routes/                # analyze.py (message/url/screenshot/payment), dashboard.py
│   ├── ml/
│   │   ├── train_model.py     # Trains TF-IDF + Logistic Regression models
│   │   ├── inference.py       # Loads models, blends ML score with rule engine
│   │   ├── tactics.py         # Explainable tactic/risk-indicator rule engine
│   │   └── artifacts/         # Saved model files (created by train_model.py)
│   ├── services/               # url_service.py, ocr_service.py, payment_service.py
│   ├── schemas/                # Pydantic request/response models
│   ├── database/               # SQLite helper (db.py) + cybershield.db (created at runtime)
│   └── requirements.txt
├── dataset/
│   └── scam_dataset.csv       # Sample labelled training data (scam vs legitimate + category)
├── notebooks/                  # (optional) put exploratory ML notebooks here
└── frontend/
    ├── src/
    │   ├── pages/              # Home, History, ThreatTrends, Training, Profile, features/*
    │   ├── components/         # Navbar, RiskMeter, InputBar, AnalysisResult, PersonalDashboard...
    │   ├── charts/              # Recharts wrappers
    │   └── services/api.js     # Talks to the backend, with sample-data fallback
    └── package.json
```

---

## 2. Running It Locally

### Backend (FastAPI + ML)

```bash
cd backend
python -m venv venv && source venv/bin/activate   # optional but recommended
pip install -r requirements.txt

# Train the ML models (creates backend/ml/artifacts/*.joblib)
python ml/train_model.py

# Start the API
uvicorn main:app --reload --port 8000
```

The API will be live at `http://localhost:8000`, with interactive docs at
`http://localhost:8000/docs`.

> **OCR note:** Screenshot analysis uses `pytesseract`, which needs the Tesseract
> OCR binary installed separately (`sudo apt install tesseract-ocr` on
> Ubuntu/Debian, `brew install tesseract` on macOS). If it's not installed, the
> screenshot endpoint still runs and clearly reports that OCR isn't available.

### Frontend (React + Vite)

```bash
cd frontend
npm install
npm run dev
```

Visit `http://localhost:5173`. The Vite dev server proxies `/api/*` requests to
`http://localhost:8000` (see `vite.config.js`), so make sure the backend is running.

If the backend isn't running, the frontend still works — every API call in
`src/services/api.js` falls back to realistic sample data so you can browse and
demo the full interface offline.

### Building for production

```bash
cd frontend
npm run build      # outputs static files to frontend/dist/
```

---

## 3. How the ML Pipeline Works (viva-ready explanation)

1. **Text preprocessing** — lowercasing and cleanup (`ml/train_model.py::clean_text`).
2. **Feature extraction** — a `TfidfVectorizer` (unigrams + bigrams, 2000 features)
   turns text into numeric vectors.
3. **Binary classification** — a `LogisticRegression` model predicts scam vs.
   legitimate from the TF-IDF vector.
4. **Category classification** — a second `LogisticRegression`, trained only on
   the scam-labelled rows, predicts which *type* of scam it is (banking/KYC,
   lottery, job, investment, tech support).
5. **Explainability layer** — `ml/tactics.py` is a transparent, regex-based rule
   engine that independently detects manipulation tactics (urgency, fear,
   authority impersonation, reward/greed, payment pressure, suspicious links,
   social pressure) and known risk indicators. This is what lets the system say
   *why* something is risky, in plain language, rather than just outputting a
   probability.
6. **Score blending** — `ml/inference.py` blends the ML probability with the
   rule-engine's tactic count. This is a deliberate, explainable design choice
   given the deliberately small demo training set (~50 rows) — call out in a
   viva that a production system would rely more heavily on the ML score once
   trained on a much larger, real-world labelled dataset, while keeping the
   rule engine for explanation.

This keeps every step inspectable and explainable, which is exactly what the
project asks for: **Detection → Risk Score → Explanation → Evidence → Action**,
never just "Scam Detected."

### Retraining with your own data

Add more labelled rows to `dataset/scam_dataset.csv` (columns: `text`, `label`
[0 = legitimate, 1 = scam], `category`) and re-run `python ml/train_model.py`.
More real-world data will substantially improve the classifier's accuracy over
this seed dataset.

---

## 4. API Reference (summary)

| Endpoint | Method | Purpose |
|---|---|---|
| `/api/analyze/message` | POST | Analyze a text message |
| `/api/analyze/url` | POST | Analyze a URL/website |
| `/api/analyze/screenshot` | POST (multipart) | OCR + analyze a screenshot |
| `/api/analyze/payment` | POST | Check a UPI ID / payment link |
| `/api/analyze/investigation` | POST | Combine multiple evidence pieces |
| `/api/history` | GET | List past analyses |
| `/api/history/{id}` | GET | Full detail of one past analysis |
| `/api/dashboard/stats` | GET | Personal risk dashboard stats |
| `/api/trends` | GET | Sample threat-trend data |
| `/api/heatmap` | GET | Sample India scam heatmap data |
| `/api/risk-over-time?period=7D|30D|3M` | GET | Risk trend chart data |
| `/api/training/questions` | GET | Scam-awareness quiz questions |
| `/api/education/lessons` | GET | Scam education lesson content |
| `/api/report/{id}` | POST | Mark an analysis as reported |

Full interactive docs: `http://localhost:8000/docs` (Swagger UI, generated by FastAPI).

---

## 5. Important Notes & Limitations

- **Demo dataset**: `dataset/scam_dataset.csv` is a small, hand-written sample
  dataset for demonstrating the pipeline. It is *not* a real-world scam corpus.
  Replace/expand it with real, properly-licensed data before drawing conclusions
  about accuracy.
- **No unsupported claims**: the system never states a message, URL, or payment
  identifier is *definitely* fraudulent — only that it shows risk indicators,
  consistent with the project's core design principle.
- **Privacy**: the app never asks for passwords or OTPs, and the Profile page
  includes a dedicated privacy section explaining what is and isn't collected.
- **AI-generation detection** is explicitly presented as an indicator only —
  the UI includes a visible disclaimer that it cannot definitively determine
  AI authorship.

---

## 6. Extending the Project

- Swap the demo dataset for a larger, real-world labelled dataset (many public
  SMS/phishing datasets exist — check licensing before use).
- Add more Scikit-learn models (Random Forest, SVM) and compare metrics —
  `train_model.py` is structured so this is a small, contained change.
- Wire `training_progress` and `reports_submitted` in `database/db.py` to real
  user actions (currently a couple of these are sample/demo values, clearly
  labelled as such in the UI and API responses).
- Add authentication if deploying beyond a local/personal demo.

---

## 7. v3 additions: six modules, sidebar, command-center visuals

Everything above is unchanged. v3 only **adds**: six independent modules, a sidebar, a Security Overview page and
a Chromium extension. Existing routes, tables, ML models and pages are untouched.

| Module | Page | API prefix | Notes |
|---|---|---|---|
| Incident Response & Recovery Assistant | `/modules/incident-response` | `/api/incident` | Curated playbooks work with no key; Gemini (optional) only reorders/annotates known steps. Resources are a fixed static list. |
| Wi-Fi & Network Auditor | `/modules/network-auditor` | `/api/network-audit` | Input only - never scans or connects to a router. Unknown answers are "not checked", never "safe". |
| Website Security Auditor | `/modules/site-auditor` | `/api/site-audit` | Own-domain, read-only (1 HEAD + 1 GET, TLS handshake, DNS). Requires an authorisation tick (also enforced server-side). |
| Suspicious Login Monitor | `/modules/login-monitor` | `/api/login-monitor` | Analyses uploaded/entered logs only. Rules always; IsolationForest only with >= `LOGIN_MIN_EVENTS_FOR_ML` (30) events. |
| AI Cybersecurity Chatbot | `/modules/chatbot` | `/api/chatbot` | Needs `GEMINI_API_KEY`; otherwise a clear "not configured" state (no canned answers). |
| Browser Security & Phishing Protection | `/modules/browser-protection` + `browser-extension/` | `/api/extension` | Passive check, no History row/PDF. See `browser-extension/README.md`. |
| Security Overview | `/overview` | `/api/overview` | Read-only aggregation of existing + new tables. |
| Report listings | `/reports/{security,investigations,incidents}` | `/api/reports-hub` | Thin read-only lists linking to the existing PDF endpoint. |

New optional env vars (see `backend/.env.example`): `CHATBOT_RATE_PER_MIN`, `INCIDENT_AI_ENABLED`, `SITE_AUDIT_RATE_PER_MIN`,
`EXTENSION_RATE_PER_MIN`, `EXTENSION_CACHE_MINUTES`, `LOGIN_MIN_EVENTS_FOR_ML`. New Python dependency: `dnspython`. No new npm packages.

**Scoring.** Every new score uses `level_from_score` (0-30 low, 31-60 medium, 61-85 high, 86-100 critical). Auditor scores are *risk* scores (0 = best); the network page also shows `100 - risk` as its "Network Security Score".

**Database migration.** `database/modules_db.py` runs only `CREATE TABLE IF NOT EXISTS` for: `incident_reports`, `incident_steps`, `network_audits`, `site_audits`, `login_events`, `login_audits`, `chat_sessions`, `chat_messages`. It runs at startup after `init_db()`, is idempotent and never alters/drops existing tables. A test copies the bundled `cybershield.db`, runs both initialisers twice and asserts every pre-existing table keeps its exact row count. Rollback = delete the eight new tables (or just ignore them).

**Inbound rate limiting** (`services/inbound_limit.py`) is keyed on the socket peer IP; `X-Forwarded-For` is not trusted. Behind a reverse proxy run uvicorn with `--proxy-headers --forwarded-allow-ips=<proxy ip>`.

**Tests.** `cd backend && python -m pytest -q` (20 original + 31 new). `cd browser-extension && node --test tests/decision.test.mjs`. `cd frontend && npm run build`.
