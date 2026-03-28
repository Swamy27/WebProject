import requests

def test_geo():
    ip = "1.1.1.1"
    url = f"https://ipapi.co/{ip}/json/"
    headers = {'User-Agent': 'CyberIntelAgent/1.0'}
    try:
        response = requests.get(url, headers=headers, timeout=5)
        response.raise_for_status()
        print(f"Success for {ip}:")
        print(response.json())
    except requests.exceptions.Timeout:
        print(f"Error: Request timed out for {ip}")
    except requests.exceptions.RequestException as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    test_geo()
