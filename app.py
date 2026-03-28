import os
import sys
import ipaddress
import time
import threading
import random
from datetime import datetime
import pytz
from flask import Flask, render_template, request, redirect, url_for, jsonify, flash
from flask_login import LoginManager, login_user, login_required, logout_user, current_user
from auth.user_system import User
from werkzeug.security import check_password_hash
import config

# Allow access to main project modules
sys.path.append(os.path.dirname(os.path.dirname(__file__)))

# Import your existing cyber logic
from collectors.threat_collector import get_ip_threat_info
from collectors.virustotal_collector import get_virustotal_report
from collectors.geo_collector import get_geo_info
from collectors.feed_collector import get_live_threat_feed
from analyzers.indicator_analyzer import analyze_ip, local_risk_engine
from scoring.threat_score import calculate_threat_score
from storage.database import (
    create_table, save_result, get_all_results, clear_history,
    save_user_config, get_user_config, get_result_by_id
)
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

def send_high_risk_alert(ip, score, risk_level, country):
    """Sends an email alert for HIGH risk IPs."""
    if not config.ENABLE_EMAIL_ALERTS:
        return
        
    try:
        msg = MIMEMultipart()
        msg['From'] = config.ALERT_EMAIL_SENDER
        msg['To'] = config.ALERT_EMAIL_RECEIVER
        msg['Subject'] = f"[SOC ALERT] High Risk IP Detected: {ip}"
        
        body = f"""
        CYBER INTELLIGENCE AGENT - ALERT
        ================================
        
        A High Risk IP address has been detected by the SOC platform.
        
        Details:
        - Target IP: {ip}
        - Threat Score: {score}/100
        - Risk Level: {risk_level}
        - Origin Country: {country or 'Unknown'}
        - Timestamp: {datetime.now(pytz.timezone('Asia/Kolkata')).strftime('%Y-%m-%d %H:%M:%S')} IST
        
        Please check the dashboard for the full intelligence report.
        """
        msg.attach(MIMEText(body, 'plain'))
        
        server = smtplib.SMTP(config.SMTP_SERVER, config.SMTP_PORT)
        server.starttls()
        # Ensure your sender uses App Passwords if Gmail
        server.login(config.ALERT_EMAIL_SENDER, config.ALERT_EMAIL_PASSWORD)
        server.send_message(msg)
        server.quit()
        print(f"[ALERT] High risk email sent successfully for {ip}")
    except Exception as e:
        print(f"[ALERT] Could not send email (Check SMTP config): str({e})")


# Create Flask app
app = Flask(__name__, template_folder="web/templates", static_folder="web/static")
app.secret_key = 'cyber-intel-secret-key-soc' # In production, use env var

# Flask-Login Setup
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

@login_manager.user_loader
def load_user(user_id):
    return User.get(int(user_id))

# --- Simulated Network Monitor Service ---
def simulated_monitor_loop():
    """
    Background thread that simulates a network monitor by finding 
    'suspicious' IPs periodically and logging them for the default user.
    """
    print("[MONITOR] Background thread started.")
    # Local-like suspicious IPs to 'discover'
    mock_targets = [
        "192.168.1.45", "10.0.0.12", "185.220.101.32", 
        "45.142.120.18", "103.111.96.166", "1.1.1.1"
    ]
    
    while True:
        try:
            time.sleep(120) # Scan every 2 minutes
            target = random.choice(mock_targets)
            print(f"[MONITOR] Suspicious activity detected from {target}")
            
            # Use user 1 (default admin) if it exists, otherwise skip
            try:
                # We need a context-free way to save or just run the logic
                # For simulation, we'll just use the existing logic if possible
                # But app context might be tricky. Let's just use the direct DB call.
                from analyzers.indicator_analyzer import analyze_ip, local_risk_engine
                from collectors.threat_collector import get_ip_threat_info
                from collectors.geo_collector import get_geo_info
                from scoring.threat_score import calculate_threat_score
                from storage.database import save_result

                local_res = local_risk_engine(target)
                score = local_res['score']
                # CORRECT RISK LOGIC strictly based on score
                if score <= 30:
                    risk = "LOW THREAT"
                elif score <= 70:
                    risk = "SUSPICIOUS ACTIVITY"
                else:
                    risk = "CRITICAL THREAT"
                geo = get_geo_info(target)
                
                save_result(
                    target, risk, score, user_id=1,
                    country=geo.get('country_name') if geo else "Internal",
                    isp=geo.get('org') if geo else "Local Network",
                    lat=geo.get('latitude') if geo else 0,
                    lon=geo.get('longitude') if geo else 0
                )
                print(f"[MONITOR] Logged detection: {target}")
            except Exception as e:
                print(f"[MONITOR] Error in scan: {e}")
        except Exception as e:
            print(f"[MONITOR] Global error: {e}")

# Start the monitor thread (Moved to __main__ block)

# --- Authentication Routes ---

@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        if User.create(username, password):
            flash('Registration successful! Please login.', 'success')
            return redirect(url_for('login'))
        else:
            flash('Username already exists.', 'error')
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        user_data = User.find_by_username(username)
        
        if user_data and check_password_hash(user_data['password_hash'], password):
            login_user(user_data['user'])
            return redirect(url_for('index'))
        else:
            flash('Invalid username or password', 'error')
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))

@app.route('/settings', methods=['GET', 'POST'])
@login_required
def settings():
    if request.method == 'POST':
        abuse_key = request.form.get('abuse_key')
        vt_key = request.form.get('vt_key')
        
        save_user_config(current_user.id, abuse_key=abuse_key, vt_key=vt_key)
        flash('API Configuration updated successfully!', 'success')
        return redirect(url_for('settings'))
    
    config_data = get_user_config(current_user.id)
    return render_template('settings.html', config=config_data)

@app.route('/update_profile', methods=['POST'])
@login_required
def update_profile():
    new_username = request.form.get('new_username')
    new_password = request.form.get('new_password')
    
    updated = False
    
    if new_username and new_username != current_user.username:
        if User.update_username(current_user.id, new_username):
            flash(f'Username updated to {new_username} successfully!', 'success')
            updated = True
        else:
            flash('Username already exists.', 'error')
            return redirect(url_for('settings'))

    if new_password:
        User.update_password(current_user.id, new_password)
        flash('Password updated successfully!', 'success')
        updated = True

    if not updated:
        flash('No changes were made.', 'info')

    return redirect(url_for('settings'))

@app.route('/api/user/config', methods=['POST'])
@login_required
def update_config_api():
    # Keep this for backward compatibility or AJAX calls
    data = request.json
    abuse_key = data.get('abuse_key')
    vt_key = data.get('vt_key')
    save_user_config(current_user.id, abuse_key=abuse_key, vt_key=vt_key)
    return jsonify({"status": "success"})

# Create database table when app starts
create_table()

@app.route('/', methods=['GET', 'POST'])
@login_required
def index():
    result = None
    error = None
    
    # Initialize history list to prevent UndefinedError
    history_rows = get_all_results(current_user.id)
    history = []
    
    # Process history for the UI
    for row in history_rows:
        history.append({
            "id": row[0],
            "ip": row[2],
            "risk": row[3],
            "score": row[4],
            "country": row[5],
            "timestamp": row[14] if len(row) > 14 else "N/A"
        })

    if request.method == 'POST':
        ip = request.form.get('ip')
        if not ip:
            error = "IP Address is required"
        else:
            try:
                # Validate IP
                ip_obj = ipaddress.ip_address(ip)
                is_private = ip_obj.is_private
                
                print(f"[INFO] Analyzing {('Private' if is_private else 'Public')} {ip_obj.version} IP: {ip}")
                
                # Fetch user-specific API keys
                user_config = get_user_config(current_user.id)
                
                # Data Collection
                threat_data = get_ip_threat_info(ip, api_key=user_config.get('abuse_key'))
                vt_data = get_virustotal_report(ip, api_key=user_config.get('vt_key'))
                geo_data = get_geo_info(ip)
                
                # Check for API availability
                using_fallback = False
                apis_failed = []
                if not threat_data: apis_failed.append("AbuseIPDB")
                if not vt_data: apis_failed.append("VirusTotal")
                if not geo_data: 
                    if not is_private:
                        apis_failed.append("GeoIP")
                        print(f"[Geo] Warning: Geolocation data missing for {ip}")
                else:
                    print(f"[Geo] Success: Got coordinates for {ip}: {geo_data.get('latitude')}, {geo_data.get('longitude')}")

                if is_private:
                    geo_data = {
                        "country_name": "Internal",
                        "city": "Internal Network",
                        "isp": "Private IP Space",
                        "org": "Private Network",
                        "latitude": 0,
                        "longitude": 0
                    }
                    if not threat_data:
                        threat_data = {"data": {}}
                    if isinstance(threat_data, dict) and "data" in threat_data:
                        threat_data["data"].update({
                            "countryName": "Internal",
                            "isp": "Private IP Space",
                            "usageType": "Internal",
                            "networkAddress": "RFC 1918 / Local",
                            "abuseEmail": "Local Administrator"
                        })

                local_engine_result = local_risk_engine(ip, geo_data=geo_data)
                ip_version = local_engine_result.get("ip_version", "IPv4")
                ip_scope = local_engine_result.get("scope", "Public")

                if is_private or (not threat_data and not vt_data):
                    # Private IP or Critical APIs failed, use local engine
                    risk_level = local_engine_result["risk_level"]
                    score = local_engine_result["score"]
                    using_fallback = True
                    print(f"[FALLBACK] Using Local Risk Engine for {ip} ({ip_scope})")
                else:
                    # Proceed with integrated data assessment
                    risk_level = analyze_ip(threat_data, vt_data, local_engine_result.get("risk_level", "LOW RISK"))
                    
                    # Extract extended info for scoring
                    country_code = None
                    isp = None
                    is_tor = False

                    if threat_data and isinstance(threat_data, dict):
                        td = threat_data.get("data")
                        if isinstance(td, dict):
                            country_code = td.get("countryCode")
                            if not isp:
                                isp = td.get("isp")
                    
                    if geo_data:
                        if geo_data.get("isp"):
                            isp = geo_data.get("isp")
                        if geo_data.get("country_code"):
                            country_code = geo_data.get("country_code")
                        is_tor = geo_data.get("is_tor", False)

                    score = calculate_threat_score(risk_level, country_code, isp, is_tor)
                    if apis_failed:
                        using_fallback = True
                        print(f"[FALLBACK] Partial API failure ({', '.join(apis_failed)}). Using available data + Local Engine supplement.")

                # CORRECT RISK LOGIC strictly based on score
                if score <= 30:
                    risk_level = "LOW THREAT"
                elif score <= 70:
                    risk_level = "SUSPICIOUS ACTIVITY"
                else:
                    risk_level = "CRITICAL THREAT"
                    
                # Setup trigger for High Risk alerting
                email_alert_triggered = (score > 70) 
                alert_country = geo_data.get("country_name") if geo_data else (threat_data.get("data", {}).get("countryName") if threat_data and isinstance(threat_data, dict) else "Unknown")
                
                # Enrichment & Transformation (Already mostly logic from pervious turn)
                is_blacklisted = False
                is_tor = False
                is_hosting = False
                abuse_reports = 0
                country_weight_val = 0
                asn = "N/A"
                last_reported = "Unknown"
                confidence = 0
                first_seen = "N/A"

                if geo_data:
                    asn = geo_data.get("asn", "N/A")
                    is_tor = geo_data.get("is_tor", False)
                    from config import SUSPICIOUS_COUNTRIES, CLOUD_PROVIDERS
                    country_code = geo_data.get("country_code")
                    if country_code in SUSPICIOUS_COUNTRIES:
                        country_weight_val = 15
                    if geo_data.get("isp") in CLOUD_PROVIDERS or geo_data.get("org") in CLOUD_PROVIDERS:
                        is_hosting = True

                if threat_data and isinstance(threat_data, dict):
                    td = threat_data.get("data")
                    if isinstance(td, dict):
                        is_blacklisted = td.get("totalReports", 0) > 0
                        abuse_reports = td.get("totalReports", 0)
                        last_reported = td.get("lastReportedAt", "Unknown")
                        confidence = td.get("abuseConfidenceScore", 0)

                if vt_data and isinstance(vt_data, dict):
                    vd = vt_data.get("data")
                    if isinstance(vd, dict):
                        attrs = vd.get("attributes", {})
                        if "first_submission_date" in attrs:
                            ts = attrs["first_submission_date"]
                            first_seen = datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S')
                        elif "first_seen_it" in attrs:
                            first_seen = attrs["first_seen_it"]

                # --- Threat Categories (Tags) ---
                categories = set()
                abuse_map = {
                    3: "Fraud Orders", 4: "DDoS Attack", 5: "FTP Brute-Force", 
                    6: "Ping of Death", 7: "Phishing Host", 8: "Fraud VOIP",
                    9: "Open Proxy", 10: "Web Spam", 11: "Email Spam", 
                    12: "Blog Spam", 13: "VPN IP", 14: "Port Scan", 
                    15: "Hacking", 16: "SQL Injection", 17: "Spoofing", 
                    18: "Brute-Force", 19: "Bad Bot", 20: "Exploited Host", 
                    21: "Web Analyzer", 22: "SSH Brute-Force", 23: "IoT Target"
                }
                
                if threat_data and isinstance(threat_data, dict):
                    td = threat_data.get("data")
                    if isinstance(td, dict):
                        reports = td.get("reports", [])
                        for report in reports:
                            cat_ids = report.get("categories", [])
                            for cid in cat_ids:
                                if cid in abuse_map:
                                    categories.add(abuse_map[cid])

                if vt_data and isinstance(vt_data, dict):
                    vd = vt_data.get("data")
                    if isinstance(vd, dict):
                        vt_tags = vd.get("attributes", {}).get("tags", [])
                        for tag in vt_tags:
                            t_lower = tag.lower()
                            if "botnet" in t_lower: categories.add("Botnet")
                            if "malware" in t_lower: categories.add("Malware C2")
                            if "phishing" in t_lower: categories.add("Phishing Host")
                            if "brute" in t_lower: categories.add("Brute-Force")
                            if "tor" in t_lower: categories.add("Tor Exit Node")
                            if "scanner" in t_lower: categories.add("Network Scanner")
                
                if is_tor:
                    categories.add("Tor Exit Node")

                # Parse WHOIS
                whois_info = {
                    "owner": geo_data.get("org", "UNKNOWN") if geo_data else "UNKNOWN",
                    "isp": geo_data.get("isp", "UNKNOWN") if geo_data else "UNKNOWN",
                    "asn": geo_data.get("asn", "UNKNOWN") if geo_data else "UNKNOWN",
                    "cidr": (threat_data.get("data") or {}).get("networkAddress", "N/A") if isinstance(threat_data, dict) else "N/A",
                    "reg_date": "N/A",
                    "hosting": "NO",
                    "abuse_email": (threat_data.get("data") or {}).get("abuseEmail", "N/A") if isinstance(threat_data, dict) else "N/A"
                }
                
                if geo_data:
                    whois_info["isp"] = geo_data.get("isp", "UNKNOWN")
                    # Simple heuristic for owner
                    whois_info["owner"] = geo_data.get("org", whois_info["isp"])
                    
                    # Hosting detection
                    hosting_keywords = ['amazon', 'google', 'microsoft', 'digitalocean', 'ovh', 'vultr', 'linode', 'hetzner']
                    isp_lower = whois_info["isp"].lower()
                    if any(k in isp_lower for k in hosting_keywords):
                        whois_info["hosting"] = "YES"
                    
                    lat = geo_data.get("latitude")
                    lon = geo_data.get("longitude")
                else:
                    lat, lon = None, None
                    # Fallback for lat/lon if we have a country name but no detailed geo
                    country_name = threat_data["data"].get("countryName") if threat_data and "data" in threat_data else None
                    if country_name:
                        # Use approximations from our heatmap data logic
                        country_coords = {
                            "United States": [37.0902, -95.7129], "China": [35.8617, 104.1954],
                            "Russia": [61.5240, 105.3188], "India": [20.5937, 78.9629],
                            "Germany": [51.1657, 10.4515], "United Kingdom": [55.3781, -3.4360],
                            "France": [46.2276, 2.2137], "Japan": [36.2048, 138.2529],
                            "Brazil": [-14.2350, -51.9253], "Canada": [56.1304, -106.3468]
                        }
                        if country_name in country_coords:
                            lat, lon = country_coords[country_name]
                            print(f"[Geo] Fallback: Using country center for {country_name}")

                if threat_data and isinstance(threat_data, dict):
                    td = threat_data.get("data")
                    if isinstance(td, dict):
                        if td.get("domain"):
                            whois_info["owner"] = td.get("domain").upper()
                        if td.get("abuseConfidenceScore", 0) > 0:
                            whois_info["abuse_email"] = f"abuse-report@{td.get('domain', 'iana.org')}"

                # Generate AI Threat Analysis Explanation
                ai_analysis = "This IP shows benign behavior and is likely a legitimate generic host. No significant threat patterns detected."
                if score >= 80:
                    ai_analysis = "CRITICAL: This IP demonstrates behavior highly consistent with automated scanning tools, brute-forcing, or botnet activity, and is likely part of an active malicious campaign."
                    if "Malware C2" in categories:
                        ai_analysis = "CRITICAL: This IP is communicating with known Malware Command and Control (C2) infrastructure, indicating an active breach or persistent automated attack."
                    elif "Phishing Host" in categories:
                        ai_analysis = "CRITICAL: This infrastructure is actively hosting credential-harvesting or phishing campaigns designed to steal user credentials."
                elif score >= 60:
                    ai_analysis = "ELEVATED: This IP shows suspicious behavior such as aggressive reconnaissance or anomalous connection attempts. Proceed with caution and monitor traffic."
                    if "Tor Exit Node" in categories or "VPN IP" in categories:
                        ai_analysis = "ELEVATED: This IP is utilizing anonymization infrastructure (Tor/VPN) which is frequently used by attackers to mask their true origin during reconnaissance."
                elif score >= 30:
                    ai_analysis = "MODERATE: This IP has a history of minor anomalous behavior or is part of a large cloud infrastructure that occasionally hosts suspicious activity."

                # Combine into result
                result = {
                    'ip': ip,
                    'risk': risk_level,
                    'score': score,
                    'threat_data': threat_data,
                    'geo_data': geo_data,
                    'using_fallback': using_fallback,
                    'apis_failed': apis_failed,
                    'local_engine': local_engine_result if using_fallback else None,
                    'breakdown': {
                        "blacklist_match": is_blacklisted,
                        "is_tor": is_tor,
                        "is_hosting": is_hosting,
                        "abuse_reports": abuse_reports,
                        "country_weight": country_weight_val
                    },
                    "timeline": {
                        "first_seen": first_seen,
                        "last_reported": last_reported,
                        "total_reports": abuse_reports,
                        "confidence": confidence
                    },
                    "threat_categories": sorted(list(categories)),
                    "whois": whois_info,
                    "ai_analysis": ai_analysis
                }

                # Save Data with User ID
                res_country = geo_data.get("country_name") if geo_data else None
                if not res_country and threat_data and isinstance(threat_data, dict):
                    res_country = (threat_data.get("data") or {}).get("countryName")
                
                res_isp = geo_data.get("isp") if geo_data else None
                if not res_isp and threat_data and isinstance(threat_data, dict):
                    res_isp = (threat_data.get("data") or {}).get("isp")

                res_usage = None
                if threat_data and isinstance(threat_data, dict):
                    res_usage = (threat_data.get("data") or {}).get("usageType")

                res_id = save_result(
                    ip, risk_level, score, 
                    user_id=current_user.id,
                    country=res_country,
                    isp=res_isp,
                    usage_type=res_usage,
                    city=geo_data.get("city") if geo_data else None,
                    region=geo_data.get("region") if geo_data else None,
                    asn=asn,
                    cidr=whois_info.get("cidr"),
                    lat=lat,
                    lon=lon
                )
                
                result['id'] = res_id
                
                # Refresh history after save
                history_rows = get_all_results(current_user.id)
                history = []
                for row in history_rows:
                    history.append({
                        "id": row[0],
                        "ip": row[2],
                        "risk": row[3],
                        "score": row[4],
                        "country": row[5],
                        "timestamp": row[14] if len(row) > 14 else "N/A"
                    })
                    
                # Fire alert asynchronously if needed
                if email_alert_triggered:
                    threading.Thread(target=send_high_risk_alert, args=(ip, score, risk_level, alert_country), daemon=True).start()

            except ValueError as e:
                error = f"Invalid Input: {str(e)}"
            except Exception as e:
                error = f"Analysis failed: {str(e)}"
                import traceback
                traceback.print_exc()

    # Prepare data for Charts
    risk_stats = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    geo_counts = {}
    
    # Risk Stats
    for row in history_rows:
        risk_text = str(row[3]).upper()
        if "HIGH" in risk_text or "CRITICAL" in risk_text: 
            risk_stats["HIGH"] += 1
        elif "MEDIUM" in risk_text or "SUSPICIOUS" in risk_text: 
            risk_stats["MEDIUM"] += 1
        else: 
            risk_stats["LOW"] += 1
        
        country = row[5] if len(row) >= 6 and row[5] else "Unknown"
        geo_counts[country] = geo_counts.get(country, 0) + 1
    
    sorted_geo = sorted(geo_counts.items(), key=lambda x: x[1], reverse=True)[:5]
    geo_stats = {
        "labels": [x[0][:10] for x in sorted_geo] if sorted_geo else ['US', 'CN', 'RU', 'IN', 'GB'],
        "data": [x[1] for x in sorted_geo] if sorted_geo else [0, 0, 0, 0, 0]
    }

    # Trend Stats (Daily analysis count for the last 7 days)
    # Using SQL directly for efficiency would be better but we have history_rows in memory
    trend_data = {}
    from collections import Counter
    all_ips = [row[2] for row in history_rows]
    all_countries = [row[5] for row in history_rows if row[5] and row[5] != "Unknown" and row[5] != "Internal"]
    
    top_ip = Counter(all_ips).most_common(1)[0][0] if all_ips else "N/A"
    top_country = Counter(all_countries).most_common(1)[0][0] if all_countries else "GLOBAL"
    
    # Recent detections (last 24h)
    import datetime as dt_mod
    one_day_ago = (dt_mod.datetime.now() - dt_mod.timedelta(hours=24))
    recent_detections = 0
    for row in history_rows:
        try:
            # row[14] is timestamp e.g. "2024-03-20 12:34:56"
            dt = dt_mod.datetime.strptime(row[14], "%Y-%m-%d %H:%M:%S")
            if dt > one_day_ago:
                recent_detections += 1
        except:
            continue
            
    active_indicators = len(set(all_ips))
    
    soc_stats = {
        "top_ip": top_ip,
        "top_country": top_country,
        "recent_detections": recent_detections,
        "active_indicators": active_indicators
    }

    for row in history_rows:
        try:
            date_str = row[14].split(" ")[0]
            trend_data[date_str] = trend_data.get(date_str, 0) + 1
        except:
            continue
    
    # Fill last 7 days
    labels = []
    data = []
    for i in range(6, -1, -1):
        d = (dt_mod.datetime.now() - dt_mod.timedelta(days=i)).strftime('%Y-%m-%d')
        labels.append(d[-5:]) # Show MM-DD
        data.append(trend_data.get(d, 0))
    
    trend_stats = {"labels": labels, "data": data}

    # Precise System Time for report
    if result:
        local_tz = pytz.timezone('Asia/Kolkata') # User is in UTC+5:30
        now = datetime.now(local_tz)
        result['timestamp'] = now.strftime("%Y-%m-%d %H:%M:%S")

    return render_template('index.html', result=result, error=error, history=history, 
                           risk_stats=risk_stats, geo_stats=geo_stats, trend_stats=trend_stats,
                           soc_stats=soc_stats)


@app.route("/export_report", methods=["GET"])
@login_required
def export_report():
    import json
    from flask import Response
    
    history = get_all_results(current_user.id)
    
    data = []
    for row in history:
        # id, user_id, ip, risk, score, country, isp, usage, city, region, asn, lat, lon, timestamp
        record = {
            "id": row[0],
            "ip": row[2],
            "risk_level": row[3],
            "score": row[4],
        }
        
        # Handle dynamic schema length (if some rows are old)
        if len(row) >= 14:
            record["latitude"] = row[12]
            record["longitude"] = row[13]
            
        data.append(record)
    
    json_str = json.dumps(data, indent=4)
    
    return Response(
        json_str,
        mimetype="application/json",
        headers={"Content-disposition": "attachment; filename=cyber_intel_report.json"}
    )

@app.route("/download_report/<int:report_id>")
@login_required
def download_single_report(report_id):
    from flask import Response
    
    row = get_result_by_id(report_id, user_id=current_user.id)
    if not row:
        flash("Report not found or access denied.", "error")
        return redirect(url_for("index"))
    
    # row index mapping based on save_result insert order:
    # 0: id, 1: user_id, 2: ip_address, 3: risk_level, 4: threat_score, 
    # 5: country, 6: isp, 7: usage_type, 8: city, 9: region, 10: asn, 11: cidr, 
    # 12: latitude, 13: longitude, 14: scan_timestamp
    
    report_lines = [
        "===================================================",
        "        CYBER INTELLIGENCE AGENT - CASE REPORT      ",
        "===================================================",
        f"TARGET IP      : {row[2]}",
        f"ASSESSMENT     : {row[3]}",
        f"THREAT SCORE   : {row[4]}/100",
        f"SCAN TIMESTAMP : {row[14]}",
        "---------------------------------------------------",
        "GEOGRAPHIC DATA",
        f"COUNTRY        : {row[5] or 'N/A'}",
        f"REGION/STATE   : {row[9] or 'N/A'}",
        f"CITY           : {row[8] or 'N/A'}",
        f"COORDINATES    : {row[12]}, {row[13]}",
        "---------------------------------------------------",
        "NETWORK INFORMATION",
        f"ISP/OWNER      : {row[6] or 'N/A'}",
        f"ASN            : {row[10] or 'N/A'}",
        f"CIDR BLOCK     : {row[11] or 'N/A'}",
        f"USAGE TYPE     : {row[7] or 'N/A'}",
        "---------------------------------------------------",
        "STATUS         : FINALIZED",
        "GENERATED BY   : SOC ENGINE V2.0",
        "===================================================",
    ]
    
    report_text = "\n".join(report_lines)
    
    filename = f"Report_{row[2]}_{row[0]}.txt"
    return Response(
        report_text,
        mimetype="text/plain",
        headers={"Content-disposition": f"attachment; filename={filename}"}
    )



@app.route("/delete_history", methods=["POST"])
@login_required
def delete_history():
    clear_history(current_user.id)
    return redirect(url_for("index"))


@app.route('/api/threat-feed', methods=['GET'])
@login_required
def threat_feed():
    try:
        feed_data = get_live_threat_feed()
        return jsonify(feed_data)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/threats/map")
@login_required
def get_threats_map():
    """Return all threats with geo-coordinates for map markers"""
    import datetime as dt_mod

    history = get_all_results(current_user.id)
    threats = []

    def is_private_ip(ip):
        """Return True if IP is a private/local/bogon address that has no geo location."""
        try:
            parts = list(map(int, ip.split('.')))
            if parts[0] == 10:
                return True
            if parts[0] == 172 and 16 <= parts[1] <= 31:
                return True
            if parts[0] == 192 and parts[1] == 168:
                return True
            if parts[0] == 127:
                return True
            if parts[0] == 169 and parts[1] == 254:
                return True
        except Exception:
            pass
        return False

    def get_age_hours(ts_str):
        """Return number of hours since scan, or None if timestamp invalid."""
        try:
            ts = dt_mod.datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
            import pytz
            local_tz = pytz.timezone('Asia/Kolkata')
            now_ist = dt_mod.datetime.now(local_tz).replace(tzinfo=None)
            diff = now_ist - ts
            return round(diff.total_seconds() / 3600, 1)
        except Exception:
            return None

    for row in history:
        # row: 0:id, 1:user_id, 2:ip, 3:risk, 4:score, 5:country, 6:isp, 7:usage,
        #       8:city, 9:region, 10:asn, 11:cidr, 12:lat, 13:lon, 14:timestamp
        if len(row) < 14:
            continue

        ip = row[2]
        lat = row[12]
        lon = row[13]

        # Skip private / internal IPs - they have no real geo location
        if is_private_ip(str(ip)):
            continue

        # Skip if no coordinates saved
        if lat is None or lon is None:
            continue

        # Skip bogus zero-coordinates (0,0 is the ocean, not a real location)
        try:
            lat_f = float(lat)
            lon_f = float(lon)
        except (ValueError, TypeError):
            continue

        if lat_f == 0.0 and lon_f == 0.0:
            continue

        # Real scan timestamp from database
        real_ts = row[14] if len(row) > 14 else None
        age_hours = get_age_hours(str(real_ts)) if real_ts else None

        threat = {
            "ip": ip,
            "risk": row[3],
            "score": row[4],
            "lat": lat_f,
            "lon": lon_f,
            "country": row[5] if len(row) >= 6 and row[5] else "Unknown",
            "city": row[8] if len(row) >= 9 and row[8] else None,
            "isp": row[6] if len(row) >= 7 and row[6] else "Unknown",
            "asn": row[10] if len(row) >= 11 and row[10] else None,
            "timestamp": real_ts,     # Real scan time from DB
            "age_hours": age_hours,   # How old this detection is
        }
        threats.append(threat)

    # Sort: most recent first
    threats.sort(key=lambda x: x["timestamp"] or "", reverse=True)

    return jsonify(threats)



@app.route("/api/threats/heatmap")
@login_required
def get_threats_heatmap():
    """Return aggregated country-level threat data for heat map"""
    
    history = get_all_results(current_user.id)
    country_data = {}
    
    # Country center coordinates (approximations)
    country_coords = {
        "United States": [37.0902, -95.7129],
        "China": [35.8617, 104.1954],
        "Russia": [61.5240, 105.3188],
        "India": [20.5937, 78.9629],
        "Germany": [51.1657, 10.4515],
        "United Kingdom": [55.3781, -3.4360],
        "France": [46.2276, 2.2137],
        "Japan": [36.2048, 138.2529],
        "Brazil": [-14.2350, -51.9253],
        "Canada": [56.1304, -106.3468]
    }
    
    for row in history:
        if len(row) >= 6 and row[5]:  # Has country
            country = row[5]
            score = row[4]
            
            if country not in country_data:
                country_data[country] = {
                    "count": 0,
                    "total_score": 0,
                    "coords": country_coords.get(country, [0, 0])
                }
            
            country_data[country]["count"] += 1
            country_data[country]["total_score"] += score
    
    # Calculate average scores
    heatmap_data = {}
    for country, data in country_data.items():
        heatmap_data[country] = {
            "count": data["count"],
            "avg_score": round(data["total_score"] / data["count"], 1),
            "coords": data["coords"]
        }
    
    return jsonify(heatmap_data)


@app.route("/api/threats/realtime")
@login_required
def get_threats_realtime():
    """Return simulated real-time attack feed (latest threats)"""
    
    history = get_all_results(current_user.id)
    
    # Return only threats with geo-data, sorted by most recent (last 5)
    threats = []
    for row in reversed(history[-5:]):  # Get last 5 entries
        if len(row) >= 14 and row[12] is not None and row[13] is not None:
            country_code = ""
            if len(row) >= 6 and row[5]:
                country_mapping = {
                    "United States": "US",
                    "China": "CN",
                    "Russia": "RU",
                    
                    "India": "IN",
                    "Germany": "DE",
                    "United Kingdom": "GB",
                    "France": "FR",
                    "Japan": "JP",
                    "Brazil": "BR",
                    "Canada": "CA"
                }
                country_code = country_mapping.get(row[5], "XX")
            
            threat = {
                "ip": row[2],
                "risk": row[3],
                "score": row[4],
                "lat": float(row[12]),
                "lon": float(row[13]),
                "country": row[5] if len(row) >= 6 else "Unknown",
                "country_code": country_code,
                "timestamp": datetime.now(pytz.timezone('Asia/Kolkata')).isoformat()
            }
            threats.append(threat)
    
    return jsonify(threats)



@app.route('/attack_map')
@login_required
def attack_map():
    return render_template('attack_map.html')

if __name__ == '__main__':
    # Ensure background thread only starts once
    if not os.environ.get('WERKZEUG_RUN_MAIN'):
        monitor_thread = threading.Thread(target=simulated_monitor_loop, daemon=True)
        monitor_thread.start()
    
    app.run(debug=True)
