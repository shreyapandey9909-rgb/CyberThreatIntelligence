import requests
from config import ABUSEIPDB_API_KEY

ABUSE_URL = "https://api.abuseipdb.com/api/v2/check"

def abuse_check(ip):
    if not ABUSEIPDB_API_KEY:
        return {'ip': ip, 'error': 'AbuseIPDB API key not configured'}
    headers = {"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": "90"}
    try:
        r = requests.get(ABUSE_URL, headers=headers, params=params, timeout=15)
        if r.status_code == 200:
            d = r.json().get('data', {})
            return {
                'ip': ip,
                'abuseConfidenceScore': d.get('abuseConfidenceScore'),
                'countryCode': d.get('countryCode'),
                'domain': d.get('domain'),
                'abuse_raw': d
            }
        else:
            return {'ip': ip, 'error': f'AbuseIPDB HTTP {r.status_code}', 'abuse_text': r.text}
    except Exception as e:
        return {'ip': ip, 'error': f'Abuse exception: {str(e)}'}
