import requests
from config import VIRUSTOTAL_API_KEY

VT_BASE = "https://www.virustotal.com/api/v3"

def vt_check(domain):
    if not VIRUSTOTAL_API_KEY:
        return {'domain': domain, 'error': 'VirusTotal API key not configured'}
    url = f"{VT_BASE}/domains/{domain}"
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}
    try:
        r = requests.get(url, headers=headers, timeout=15)
        if r.status_code == 200:
            data = r.json().get('data', {})
            attrs = data.get('attributes', {})
            last_stats = attrs.get('last_analysis_stats', {})
            return {
                'domain': domain,
                'harmless': last_stats.get('harmless'),
                'malicious': last_stats.get('malicious'),
                'suspicious': last_stats.get('suspicious'),
                'vt_raw': data
            }
        else:
            return {'domain': domain, 'error': f'VT HTTP {r.status_code}', 'vt_text': r.text}
    except Exception as e:
        return {'domain': domain, 'error': f'VT exception: {str(e)}'}
