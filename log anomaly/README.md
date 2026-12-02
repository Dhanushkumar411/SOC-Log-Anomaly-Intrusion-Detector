# SentinelLog — SOC Log Anomaly & Intrusion Detector

An intermediate **SOC / Detection Engineering** platform built in Python + Flask, ready to open in **PyCharm** and deploy directly to **Vercel** as a serverless Python web application.

## Features
- **Multi-Format Log Parsers (`detector/parsers.py`)**: Auto-detects and normalizes mixed logs across:
  - Linux SSH / `auth.log` / `sudo` syslog
  - Nginx / Apache Combined HTTP Access logs
  - Firewall / Network Flow logs (arrow & key-value syslog formats)
  - JSON / CloudTrail audit logs
- **MITRE ATT&CK Rule Engine (`detector/rules.py`, `rules/soc_rules.json`)**:
  - Sliding-window SSH Brute-Force (`T1110.001`) & Password Spraying (`T1110.003`)
  - Brute-Force Followed by Login Compromise (`T1078`)
  - Privilege Escalation / Sudo Abuse (`T1548.003`)
  - URL-decoded SQLi (`T1190`), XSS/Log4Shell (`T1059.007`), Path Traversal (`T1083`), OS Command Injection (`T1505.003`), Scanner Enumeration (`T1595.002`)
  - Network Port Sweep (`T1046`), High-Volume Exfiltration (`T1041`), Cloud Audit Tampering (`T1562.008`)
- **Statistical Anomaly Detection (`detector/anomaly.py`)**:
  - Time-bucket volume burst detection via **Modified Z-Score (MAD)**
  - **Shannon Entropy** inspection for obfuscated / base64 payloads
  - **C2 Beaconing** periodic callback detection (low inter-arrival jitter `CV <= 0.25`)
  - HTTP 4xx/5xx error-ratio outlier & off-hours privileged authentication detection
- **Kill-Chain Correlation & Risk Scoring (`detector/engine.py`)**:
  - Groups alerts + anomalies per entity into prioritized `CRITICAL`/`HIGH`/`MEDIUM`/`LOW` incidents (0–100 risk score) with extracted IOCs and JSON/CSV export.

## Project Structure
```text
├── api/index.py          # Vercel Python serverless entrypoint
├── app.py                # Local Flask runner (PyCharm / CLI)
├── cli.py                # Command-line log analyzer
├── detector/
│   ├── anomaly.py        # Statistical anomaly detectors (Z-score, entropy, C2 jitter)
│   ├── engine.py         # Orchestration, CIDR allowlisting & incident correlation
│   ├── models.py         # Canonical NormalizedEvent, Alert, Anomaly, Incident models
│   ├── parsers.py        # Multi-format log parsers
│   ├── samples.py        # Built-in realistic SOC attack scenarios
│   ├── rules.py          # MITRE ATT&CK rule evaluator
│   └── web.py            # Flask app factory & REST API
├── rules/soc_rules.json  # Configurable MITRE-mapped detection rules
├── samples/              # Sample .log files for CLI / local testing
├── static/               # SOC Dashboard CSS & JS
├── templates/            # SOC Dashboard HTML
├── tests/                # Pytest suite
├── .run/                 # Shared PyCharm Run Configurations
├── pyproject.toml
├── requirements.txt
└── vercel.json
```

## Opening & Running in PyCharm
1. Open **PyCharm** -> **File -> Open...** and select this project folder (`d:\log anomaly`).
2. Configure your Python interpreter (Python 3.10+) and install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. PyCharm automatically detects the shared run configurations in `.run/`:
   - **Run SOC Web Dashboard** (`app.py`) -> opens `http://127.0.0.1:5000`
   - **Run Pytest Suite** -> runs all unit & API integration tests
4. Optional CLI usage:
   ```bash
   python cli.py analyze samples/mixed_incident.log --output report.json
   ```

## Deploying to Vercel
1. Push this repository to GitHub / GitLab / Bitbucket (or use the Vercel CLI).
2. In **Vercel**: click **Add New -> Project** -> import the repository -> **Deploy** (Vercel automatically detects `api/index.py`, `vercel.json`, `requirements.txt`, and `.python-version`).
3. Or deploy from terminal with Vercel CLI:
   ```bash
   npm i -g vercel
   vercel --prod
   ```
