import ipaddress
import sys
import os

# Add project root to sys.path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from analyzers.indicator_analyzer import local_risk_engine

def test_ip_detection():
    test_cases = [
        ("192.168.1.1", "IPv4", "Private"),
        ("127.0.0.1", "IPv4", "Private"),
        ("8.8.8.8", "IPv4", "Public"),
        ("::1", "IPv6", "Private"),
        ("fe80::1", "IPv6", "Private"),
        ("2001:4860:4860::8888", "IPv6", "Public"),
        ("2001:41d0:1:1::1", "IPv6", "Public") # In suspicious range
    ]

    print("--- IP Detection Verification ---")
    all_passed = True
    for ip, expected_version, expected_scope in test_cases:
        result = local_risk_engine(ip)
        version = result.get("ip_version")
        scope = result.get("scope")
        
        status = "PASSED" if version == expected_version and scope == expected_scope else "FAILED"
        if status == "FAILED":
            all_passed = False
        
        print(f"IP: {ip:25} | Expected: {expected_version}/{expected_scope:7} | Got: {version}/{scope:7} | Result: {status}")
        if "findings" in result:
             print(f"  Findings: {result['findings']}")

    if all_passed:
        print("\n✅ All IP detection tests passed!")
    else:
        print("\n❌ Some IP detection tests failed.")

if __name__ == "__main__":
    test_ip_detection()
