# Copy this file to config_local.py and fill in real values.
# DO NOT commit real API keys to a public repo.

import os
from dotenv import load_dotenv
load_dotenv()

MONGO_URI = os.getenv('MONGO_URI', 'YOUR_MONGO_ATLAS_CONNECTION_STRING')
VIRUSTOTAL_API_KEY = os.getenv('VIRUSTOTAL_API_KEY', '')
ABUSEIPDB_API_KEY = os.getenv('ABUSEIPDB_API_KEY', '')
