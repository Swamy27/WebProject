
import ipaddress
import sys
import os

# Add project root to sys.path
sys.path.append(os.getcwd())

from analyzers.indicator_analyzer import analyze_ip

def check_ip_validation(ip):
    try:
        ip_obj = ipaddress.ip_address(ip)
        print(f"IP '{ip}' is valid.")
        if ip_obj.is_private:
            print(f"IP '{ip}' is PRIVATE.")
        else:
            print(f"IP '{ip}' is PUBLIC.")
    except ValueError:
        print(f"IP '{ip}' is INVALID.")

# Mock data to simulate what AbuseIPDB might return for a private IP if we were to mock it,
# or simply test the analyzer with empty/malformed data.
def test_analyzer_with_missing_data():
    print("\nTesting Analyzer with missing data (simulating error response)...")
    try:
        # AbuseIPDB often returns this for errors
        mock_threat_data_error = {
            "errors": [
                {"detail": "The ip address must be a public IP address."}
            ]
        }
        analyze_ip(mock_threat_data_error)
        print("Analyzer passed (Unexpected).")
    except KeyError as e:
        print(f"Analyzer CRASHED as expected with KeyError: {e}")
    except Exception as e:
        print(f"Analyzer CRASHED with {type(e).__name__}: {e}")

if __name__ == "__main__":
    check_ip_validation("192.168.1.1")
    check_ip_validation("invalid-ip")
    test_analyzer_with_missing_data()
