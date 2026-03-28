import requests
from config import ABUSEIPDB_API_KEY, ABUSEIPDB_URL

def test_abuseipdb():
    print(f"Testing AbuseIPDB with Key: {ABUSEIPDB_API_KEY[:5]}...")
    headers = {
        "Key": ABUSEIPDB_API_KEY,
        "Accept": "application/json"
    }
    params = {
        "ipAddress": "118.25.6.39", # Known bad IP often
        "maxAgeInDays": 90
    }
    try:
        response = requests.get(ABUSEIPDB_URL, headers=headers, params=params)
        print(f"Status: {response.status_code}")
        if response.status_code == 200:
            print("Response:", response.json())
        else:
            print("Error:", response.text)
    except Exception as e:
        print(f"Exception: {e}")

if __name__ == "__main__":
    test_abuseipdb()
