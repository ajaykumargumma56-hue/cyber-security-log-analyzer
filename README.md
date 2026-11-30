<<<<<<< HEAD
# CyberSentinel - Cybersecurity Log Analyzer (Flask + scikit-learn)

## Folder structure
```
cyber_log_analyzer/
├── backend/app.py            Flask app: auth, upload, APIs, PDF/CSV reports
├── ml/detector.py            Log parser + Isolation Forest + rule engine
├── ml/sample.py              Demo log generator
├── database/schema.sql       SQLite schema (db file is created automatically)
├── frontend/templates/       HTML pages (Jinja2 + Bootstrap 5)
├── frontend/static/          css/style.css, js/app.js (Chart.js dashboards)
├── sample_data/              sample_logs.csv / .json / .txt
└── requirements.txt
```
## Install & run (Python 3.9+)
```
cd cyber_log_analyzer
python -m venv venv
venv\Scripts\activate          # Windows   (Linux/Mac: source venv/bin/activate)
pip install -r requirements.txt
python backend/app.py
```
Open http://127.0.0.1:5000 . The SQLite database (database/app.db) is created from database/schema.sql on first start.
Internet is needed in the browser only for Bootstrap/Chart.js CDN files.

## Demo flow
Register -> Login -> Upload Logs -> "Load demo dataset" (or upload a file from sample_data/) -> Dashboard, Threat Detection, Alerts, Reports (PDF/CSV).

## How detection works
Each log line is normalised and turned into features (hour, failed/successful login, attack-pattern matches, HTTP errors, per-IP volume,
failed-login peak in 10 min, distinct accounts, burst rate). An Isolation Forest scores anomalies; a rule engine labels Brute Force,
Credential Stuffing, Account Compromise, Injection, Sensitive Path Probe and Off-Hours Login and assigns Low/Medium/High/Critical severity.
Everything shown in the UI comes from the database filled by this analysis - no hard-coded results.

## Security
Hashed passwords (scrypt), CSRF tokens, input validation, extension/size (5 MB)/binary checks on uploads, uploads parsed as data only
(never executed or saved to disk), parameterised SQL, Jinja auto-escaping, CSV formula-injection guard, CSP and security headers,
per-user data isolation, 2-hour sessions with HttpOnly/SameSite cookies.
For deployment: run behind HTTPS with a production server (gunicorn/waitress) and set SESSION_COOKIE_SECURE=True.

## Review fixes and validation
- Fixed the Bootstrap log-detail modal initialization in `frontend/static/js/app.js`.
- Clamped API log pagination to a minimum page size of 1 and a maximum of 100 in `backend/app.py`.
- Resized the PDF alert table columns to fit the printable A4 content width.
- Validated source-IP values as IPv4/IPv6 in `ml/detector.py`; invalid values are normalized to `unknown`.
- Checked Python syntax and ran the detector against all three bundled sample datasets (CSV, JSON and TXT). Each sample format parsed 509 records and produced consistent demo results.

## Important limitations before real deployment
This is a student prototype, not a production SOC product. Add login rate limiting, stronger operational logging, automated tests, and a production secret-management strategy before deployment. The anomaly model is fitted separately to each uploaded file and is unsupervised; the demo counts are not accuracy measurements. Timestamps are normalized to UTC, so the off-hours rule currently evaluates UTC hours rather than each user's local timezone. Validate results with labeled data before making claims about precision, recall or accuracy.
=======
# cyber-security-log-analyzer
>>>>>>> 6222a3a2eaffbecc3c5c45d185d26c2e3b85c492
