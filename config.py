# config.py
# This file stores configuration values

# ⚠️ IMPORTANT: Add your API keys via the Settings > API Key Manager page in the dashboard.
# Hardcoded keys are kept empty here intentionally for security. 

# AbuseIPDB Configuration
# Get a free key at: https://www.abuseipdb.com/api
ABUSEIPDB_API_KEY = ""  # Leave empty — set via Settings page per user
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"

# VirusTotal Configuration
# Get a free key at: https://www.virustotal.com/gui/my-apikey
VIRUSTOTAL_API_KEY = ""  # Leave empty — set via Settings page per user
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/ip_addresses"

# Risk Configuration
# Countries known for high cyber threat activity (Example list)
SUSPICIOUS_COUNTRIES = ["CN", "RU", "KP", "IR", "BR", "IN", "VN"]

# Cloud providers often used for attacks (Hosting/VPN/Proxy)
CLOUD_PROVIDERS = [
    "Amazon", "Google", "Microsoft", "DigitalOcean", "Hetzner", "Aliyun", 
    "Tencent", "OVH", "Choopa", "Linode", "Vultr", "Azure", "AWS"
]

# Email Alert Configuration (Mock/Template)
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
ALERT_EMAIL_SENDER = "soc-alerts@example.com"
ALERT_EMAIL_PASSWORD = "your-app-password"
ALERT_EMAIL_RECEIVER = "admin@example.com"
ENABLE_EMAIL_ALERTS = True # Set to False to disable
