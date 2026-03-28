from analyzers.indicator_analyzer import analyze_ip, local_risk_engine
from collectors.threat_collector import get_ip_threat_info
from collectors.geo_collector import get_geo_info
from scoring.threat_score import calculate_threat_score
import sys
import os

def run_benchmark():
    # Test 1: Known malicious CIDR (Now should hit HIGH RISK easily)
    # 185.220.101.42 is in 185.220.0.0/16
    ip = "185.220.101.42" 
    print(f"\n--- Testing IP: {ip} (Expected: HIGH RISK via Local) ---")
    
    # Simulate Geo Data for a suspicious country
    mock_geo = {"country_code": "RU", "country_name": "Russia", "isp": "Tor Exit Node"}
    
    local_res = local_risk_engine(ip, geo_data=mock_geo)
    print(f"Local Engine Result: {local_res['risk_level']} (Score: {local_res['score']})")
    print(f"Findings: {', '.join(local_res['findings'])}")
    
    # Merged analysis (API Offline simulation)
    risk = analyze_ip(None, vt_data=None, local_risk_level=local_res['risk_level'])
    print(f"Merged Risk Level (API Offline): {risk}")
    
    score = calculate_threat_score(risk, mock_geo.get('country_code'), mock_geo.get('isp'))
    print(f"Final Threat Score: {score}/100")

    # Test 2: Datacenter IP in suspicious country
    ip2 = "104.21.0.1" # Cloudflare
    print(f"\n--- Testing IP: {ip2} (Expected: MEDIUM or HIGH depending on Geo) ---")
    local_res2 = local_risk_engine(ip2, geo_data=mock_geo)
    print(f"Local Engine Result: {local_res2['risk_level']} (Score: {local_res2['score']})")
    
    # Test 3: Clean looking IP
    ip3 = "8.8.8.8"
    print(f"\n--- Testing IP: {ip3} (Expected: LOW RISK) ---")
    local_res3 = local_risk_engine(ip3, geo_data={"country_code": "US"})
    print(f"Local Engine Result: {local_res3['risk_level']} (Score: {local_res3['score']})")

if __name__ == "__main__":
    run_benchmark()
