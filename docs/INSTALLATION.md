# Installation

## Requirements

- Python 3.12
- Linux (the live audit reads Linux paths and runs `ss`, `ufw`/`iptables`)
- No root access required; checks that need unreadable files report SKIP

## Setup

```bash
git clone https://github.com/Akhil-DSec/finance-linux-hardening-auditor.git
cd finance-linux-hardening-auditor

python -m venv .venv
.venv/bin/pip install -r requirements.txt
```

`requirements.txt` installs `streamlit`, `matplotlib` (architecture diagram
generation only), and `pytest`.

## Usage

List all checks with their mappings:

```bash
PYTHONPATH=src .venv/bin/python -m auditor.cli list-checks
```

Audit a synthetic fixture host:

```bash
PYTHONPATH=src .venv/bin/python -m auditor.cli audit \
  --host fixtures/misconfigured --name misconfigured \
  --db data/results.db \
  --json data/misconfigured-report.json \
  --md data/misconfigured-report.md
```

Audit the hardened fixture (expected exit code 0):

```bash
PYTHONPATH=src .venv/bin/python -m auditor.cli audit \
  --host fixtures/hardened --name hardened --db data/results.db
```

Audit the live local system (read-only; exit code 1 if any check fails):

```bash
PYTHONPATH=src .venv/bin/python -m auditor.cli audit --live --name live-vm --db data/results.db
```

Run the dashboard:

```bash
.venv/bin/streamlit run app.py
```

Run the tests:

```bash
.venv/bin/python -m pytest -q
```

Regenerate the architecture diagram:

```bash
.venv/bin/python scripts/generate_architecture.py
```

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Audit clean — no failed checks |
| 1 | Audit found failed checks |
| 2 | Runtime error (for example, host directory not found) |
