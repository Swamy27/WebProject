from collectors.threat_collector import get_ip_threat_info
from analyzers.indicator_analyzer import analyze_ip
from scoring.threat_score import calculate_threat_score
from reports.report_generator import generate_report
from storage.database import create_table, save_result, get_all_results


def main():
    create_table()  # create database table if not exists

    ip_input = input("Enter IP addresses (comma separated): ")
    ip_list = ip_input.split(",")

    for ip in ip_list:
        ip = ip.strip()

        if not ip:
            continue

        threat_data = get_ip_threat_info(ip)
        risk_level = analyze_ip(threat_data)
        score = calculate_threat_score(threat_data)

        generate_report(ip, risk_level, score)
        save_result(ip, risk_level, score)


if __name__ == "__main__":
    main()
