# Cyber Threat Intelligence Dashboard

## Overview
A lightweight Flask-based dashboard that aggregates threat intelligence lookups from VirusTotal (domains) and AbuseIPDB (IPs), stores results in MongoDB Atlas, visualizes IOC trends, and supports tagging + exporting.

## Quickstart

1. Create a Python virtualenv and activate it:
```bash
python -m venv venv
source venv/bin/activate   # macOS/Linux
venv\Scripts\activate    # Windows
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

3. Edit `config.py` and add your keys and MongoDB URI.

4. Run the app:
```bash
python app.py
```

5. Open `http://127.0.0.1:5000/` in your browser.

## Notes
- This is a starter project. For production, disable `debug=True`, enable proper error handling, secrets management, authentication, and API rate-limiting.
- If you don't have API keys, you can still run the app and the lookups will return friendly error messages.

