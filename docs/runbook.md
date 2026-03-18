# Skyview Runbook

## Purpose
This runbook explains how to start, validate, and troubleshoot the dashboard in a WSL-based workflow.

---

## Environment Standard
Use:
- WSL Linux environment
- Python virtual environment created inside WSL
- VS Code opened from WSL using `code .`

Do not mix:
- Windows PowerShell virtualenv activation
- Windows Python package installs
- WSL Python environments
for the same active run path.

---

## First-Time Setup
From WSL:

```bash
cd /path/to/soc_intel_dashboard_mvp
python3 -m venv .venv
source .venv/bin/activate
pip3 install -r requirements.txt
cp .env.example .env
python -m streamlit run app/main.py