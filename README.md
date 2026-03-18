# Skyview MVP

A Streamlit-based Skyview platform integrating OpenCTI and Cortex XSOAR.

## MVP Pages
1. Executive Overview
2. Threat Intelligence
3. Incidents & Response

## Next Pages
4. MITRE Coverage
5. Hunt Operations
6. Automation Health

## Features in this scaffold
- Secure environment-variable configuration
- OpenCTI GraphQL integration
- XSOAR REST integration
- Normalized analytics services
- Streamlit multi-page app
- Docker support
- Mock-data fallback for offline development

## Quick Start

```bash
python3 -m venv .venv
source .venv/bin/activate
pip3 install -r requirements.txt
cp .env.example .env
streamlit run app/main.py
```

## Docker

```bash
docker compose up --build
```

## Security Notes
- Never commit `.env`
- Use read-only service accounts where possible
- Rotate API tokens regularly
- Review TLS verification settings before production deployment
