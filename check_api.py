import requests
import sys
sys.path.insert(0, '.')
from config import ABUSEIPDB_API_KEY, ABUSEIPDB_URL, VIRUSTOTAL_API_KEY, VIRUSTOTAL_URL

print('[AbuseIPDB] Testing API key...')
print('Key prefix: ' + ABUSEIPDB_API_KEY[:12] + '...')
headers_abuse = {'Key': ABUSEIPDB_API_KEY, 'Accept': 'application/json'}
params = {'ipAddress': '8.8.8.8', 'maxAgeInDays': 90}
try:
    resp = requests.get(ABUSEIPDB_URL, headers=headers_abuse, params=params, timeout=10)
    print('Status: ' + str(resp.status_code))
    data = resp.json()
    if 'errors' in data:
        print('API Error: ' + str(data['errors']))
    elif 'data' in data:
        print('SUCCESS. Score: ' + str(data['data'].get('abuseConfidenceScore')))
    else:
        print('Unexpected: ' + str(data))
except Exception as e:
    print('FAIL: ' + str(e))

print()
print('[VirusTotal] Testing API key...')
if 'YOUR_KEY' in VIRUSTOTAL_API_KEY:
    print('ERROR: VirusTotal API key is a placeholder. Please set a real key in config.py')
else:
    headers_vt = {'x-apikey': VIRUSTOTAL_API_KEY}
    try:
        url = VIRUSTOTAL_URL + '/8.8.8.8'
        resp = requests.get(url, headers=headers_vt, timeout=10)
        print('Status: ' + str(resp.status_code))
        if resp.status_code == 200:
            data = resp.json()
            stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
            print('SUCCESS. Stats: ' + str(stats))
        else:
            print('Response: ' + resp.text[:300])
    except Exception as e:
        print('FAIL: ' + str(e))
