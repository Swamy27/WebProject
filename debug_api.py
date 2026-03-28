import sys
import os
sys.path.append(os.getcwd())
# Ensure we can import config
sys.path.append(r"c:\Users\hmmal\OneDrive\Desktop\Cyber agent\cyber-intel-agent")

from config import ABUSEIPDB_API_KEY
from collectors.threat_collector import get_ip_threat_info
import json

# Known bad IP (often reported)
ip = "185.220.101.4" 
print(f"Testing IP: {ip}")
try:
    data = get_ip_threat_info(ip)
    print(json.dumps(data, indent=2))
except Exception as e:
    print(f"Error: {e}")
