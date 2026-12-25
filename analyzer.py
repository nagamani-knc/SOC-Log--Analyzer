from pathlib import Path
import os
import csv
import ipaddress
import requests

from collections import Counter
from datetime import datetime, timedelta
from dotenv import load_dotenv

# Load API key from .env
load_dotenv(
    dotenv_path=Path(__file__).resolve().parent / ".env"
)
print("API key loaded:", bool(os.getenv("IPDB_API_KEY")))
# Configuration
LOG_FILE = "logs/sample_auth.log"
REPORT_FILE = "reports/security_report.csv"
TIMELINE_FILE = "reports/login_timeline.csv"
TIME_ALERT_FILE = "reports/time_based_alerts.csv"

THRESHOLD = 3
TIME_WINDOW_MINUTES = 5

os.makedirs("reports", exist_ok=True)

# Data storage
failed_attempts = Counter()
failed_login_times = {}
successful_attempts = Counter()
event_timestamps = {}
login_events = []

# Read and analyze SSH logs
with open(LOG_FILE, "r") as file:
    for line in file:

        if "Failed password" in line:
            ip = line.split(" from ")[1].split(" ")[0]
            timestamp = " ".join(line.split()[:3])

            event_timestamps[ip] = timestamp
            failed_attempts[ip] += 1

            login_time = datetime.strptime(
                f"{timestamp} 2026",
                "%b %d %H:%M:%S %Y"
            )

            if ip not in failed_login_times:
                failed_login_times[ip] = []

            failed_login_times[ip].append(login_time)

            login_events.append({
                "Timestamp": timestamp,
                "IP Address": ip,
                "Login Type": "Failed"
            })

        elif "Accepted password" in line:
            ip = line.split(" from ")[1].split(" ")[0]
            timestamp = " ".join(line.split()[:3])

            event_timestamps[ip] = timestamp
            successful_attempts[ip] += 1

            login_events.append({
                "Timestamp": timestamp,
                "IP Address": ip,
                "Login Type": "Successful"
            })


# Time-based brute-force detection
time_based_suspicious = []

for ip, timestamps in failed_login_times.items():

    timestamps.sort()

    for i in range(len(timestamps)):
        window_end = timestamps[i] + timedelta(
            minutes=TIME_WINDOW_MINUTES
        )

        attempts_in_window = sum(
            1 for timestamp in timestamps
            if timestamps[i] <= timestamp <= window_end
        )

        if attempts_in_window >= THRESHOLD:
            time_based_suspicious.append(ip)
            break


# Collect all IP addresses
all_ips = set(failed_attempts) | set(successful_attempts)
suspicious_ips = []

# Generate CSV security report
with open(REPORT_FILE, "w", newline="") as csvfile:

    writer = csv.writer(csvfile)

    writer.writerow([
        "Timestamp",
        "IP Address",
        "Failed Logins",
        "Successful Logins",
        "Status"
    ])

    for ip in sorted(all_ips):

        failed = failed_attempts[ip]
        successful = successful_attempts[ip]

        if failed >= 5:
            status = "CRITICAL"
        elif failed >= 3:
            status = "HIGH"
        elif failed > 0 and successful > 0:
            status = "MIXED ACTIVITY"
        elif failed >= 1:
            status = "LOW"
        elif successful > 0:
            status = "Successful Login"
        else:
            status = "Normal"

        writer.writerow([
            event_timestamps.get(ip, "Unknown"),
            ip,
            failed,
            successful,
            status
        ])

        if status in ["HIGH", "CRITICAL", "MIXED ACTIVITY"]:
            suspicious_ips.append(ip)


# Calculate dashboard statistics
total_failed = sum(failed_attempts.values())
total_successful = sum(successful_attempts.values())
total_logins = total_failed + total_successful

print("\n========== SOC SECURITY DASHBOARD ==========")
print("Total Login Attempts:", total_logins)
print("Failed Logins:", total_failed)
print("Successful Logins:", total_successful)
print("Suspicious IP Addresses:", len(suspicious_ips))
print("============================================")

print("\nSOC Security Report generated successfully!")

# Basic brute-force alerts
print("\n===== SECURITY ALERTS =====")

for ip, count in failed_attempts.items():
    if count >= THRESHOLD:
        print(
            f"ALERT: Possible brute-force attack from {ip} "
            f"({count} failed attempts)"
        )

# Time-based alerts
print("\n===== TIME-BASED BRUTE-FORCE ALERTS =====")

if time_based_suspicious:
    for ip in sorted(set(time_based_suspicious)):
        print(
            f"ALERT: {ip} generated {failed_attempts[ip]} "
            f"failed logins within a {TIME_WINDOW_MINUTES}-minute "
            "detection window."
        )
else:
    print("No time-based brute-force activity detected.")

# Suspicious IP addresses
print("\n===== SUSPICIOUS IP ADDRESSES =====")

for ip in suspicious_ips:
    print(ip)

# Login timeline
print("\n===== LOGIN TIMELINE =====")

for event in login_events:
    print(
        event["Timestamp"],
        "|",
        event["IP Address"],
        "|",
        event["Login Type"]
    )

print("\nTotal Timeline Events:", len(login_events))

# Export login timeline
with open(TIMELINE_FILE, "w", newline="") as csvfile:

    writer = csv.DictWriter(
        csvfile,
        fieldnames=["Timestamp", "IP Address", "Login Type"]
    )

    writer.writeheader()
    writer.writerows(login_events)

print("Login timeline saved:", TIMELINE_FILE)
print("Report location:", REPORT_FILE)

# Export time-based alerts
with open(TIME_ALERT_FILE, "w", newline="") as csvfile:

    writer = csv.writer(csvfile)

    writer.writerow([
        "IP Address",
        "Failed Attempts",
        "Time Window",
        "Alert"
    ])

    for ip in sorted(set(time_based_suspicious)):
        writer.writerow([
            ip,
            failed_attempts[ip],
            f"{TIME_WINDOW_MINUTES} minutes",
            "Possible Brute Force Attack"
        ])

print("Time-based alert report saved:", TIME_ALERT_FILE)


# ==========================================
# IP REPUTATION CHECKER - IP-DB API
# ==========================================

def check_ip_reputation(ip):

    api_key = os.getenv("IPDB_API_KEY")

    if not api_key:
        print("ERROR: IPDB_API_KEY not found in .env file.")
        return

    try:
        address = ipaddress.ip_address(ip)

        if not address.is_global:
            print("Please enter a public IP address.")
            return

        print("\nChecking IP reputation...")

        url = f"https://api.ip-db.com/v1/check/{ip}"

        headers = {
            "Key": api_key
        }

        response = requests.get(
            url,
            headers=headers,
            timeout=15
        )

        response.raise_for_status()

        data = response.json()

        print("\n===== IP REPUTATION REPORT =====")
        print("IP Address:", data.get("ipAddress", ip))
        print("Abuse Confidence Score:",
              data.get("abuseConfidenceScore", "N/A"))
        print("Risk Level:", data.get("scoreLabel", "N/A"))
        print("Network Type:", data.get("networkType", "N/A"))
        print("Country:", data.get("countryName", "N/A"))
        print("ISP:", data.get("isp", "N/A"))
        print("Total Reports:", data.get("totalReports", "N/A"))
        print("Blacklist Sources:",
              data.get("blacklistSources", []))
        print("================================")

    except ValueError:
        print("Invalid IP address. Please enter a valid IP.")

    except requests.exceptions.HTTPError as error:
        print("API HTTP Error:", error)
        if response.status_code == 401:
            print("Check whether your API key is valid.")

    except requests.exceptions.RequestException as error:
        print("API Connection Error:", error)

    except ValueError as error:
        print("Invalid API response:", error)


# Ask user for an IP reputation lookup
print("\n===== IP REPUTATION CHECKER =====")

ip_to_check = input(
    "Enter a public IP address to check (or press Enter to skip): "
).strip()

if ip_to_check:
    check_ip_reputation(ip_to_check)
else:
    print("IP reputation lookup skipped.")

print("\nSOC Log Analyzer completed successfully!")
