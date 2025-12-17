import os
import csv
import time
import argparse
from datetime import datetime
import requests


# =========================
# Config
# =========================

API_KEY = os.getenv("ABUSEIPDB_API_KEY")
if not API_KEY:
    raise RuntimeError("ABUSEIPDB_API_KEY not set")

URL = "https://api.abuseipdb.com/api/v2/check"

HEADERS = {
    "Accept": "application/json",
    "Key": API_KEY
}

# =========================
# Functions
# =========================

def check_ip(ip):
    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90
    }

    response = requests.get(
        URL,
        headers=HEADERS,
        params=params,
        timeout=10
    )

    if response.status_code != 200:
        print(f"[!] Failed to check {ip} (HTTP {response.status_code})")
        return None

    return response.json()["data"]

def check_ip_vt(ip):
    api_key = os.getenv("VT_API_KEY")
    if not api_key:
        return None

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {
        "x-apikey": api_key
    }

    response = requests.get(url, headers=headers, timeout=10)
    if response.status_code != 200:
        print(f"[!] VT failed for {ip} (HTTP {response.status_code})")
        return None

    stats = response.json()["data"]["attributes"]["last_analysis_stats"]
    return stats.get("malicious", 0)



def get_risk_level(score):
    if score >= 50:
        return "HIGH"
    elif score >= 20:
        return "MEDIUM"
    else:
        return "LOW"

def final_risk_level(abuse_score, vt_score):
    if abuse_score >= 50 or vt_score >= 10:
        return "HIGH"
    elif abuse_score >= 20 or vt_score >= 5:
        return "MEDIUM"
    else:
        return "LOW"

def decision_reason(abuse_score, vt_score):
    reasons = []
    if abuse_score >= 50:
        reasons.append(f"High AbuseIPDB score ({abuse_score})")
    if vt_score >= 10:
        reasons.append(f"VirusTotal malicious detections ({vt_score})")
    return " AND ".join(reasons)

# =========================
# Main
# =========================
parser = argparse.ArgumentParser(description="IP reputation checker (AbuseIPDB + optional VirusTotal)")
parser.add_argument("--input", default="ips.csv", help="Input CSV file with an 'ip' column")
parser.add_argument("--output", default="result.csv", help="Output CSV file")
args = parser.parse_args()

with open(args.input, newline="") as infile, \
     open(args.output, "w", newline="") as outfile, \
     open("blocklist.txt", "w") as blockfile:
    reader = csv.DictReader(infile)
    fieldnames = [
    "ip",
    "abuse_score",
    "vt_score",
    "country",
    "reports",
    "final_risk",
    "decision_reason"
    ]

    writer = csv.DictWriter(outfile, fieldnames=fieldnames)

    writer.writeheader()
    blockfile.write("# Auto-generated blocklist\n")
    blockfile.write(f"# Generated at: {datetime.now()}\n\n")


    for row in reader:
        ip = row["ip"].strip()
        print(f"Checking {ip}...")

        time.sleep(1)  # Prevent API rate limit

        data = check_ip(ip)
        if not data:
            continue

        vt_score = check_ip_vt(ip)
        print(f"VT malicious score: {vt_score}")

        score = data["abuseConfidenceScore"]
        country = data["countryCode"]
        reports = data["totalReports"]

        vt_score = vt_score or 0
        final_risk = final_risk_level(score, vt_score)
        reason = decision_reason(score, vt_score)

        if final_risk == "LOW":
            continue
        if final_risk == "HIGH":
            blockfile.write(f"{ip}\n")

        writer.writerow({
                       "ip": ip,
                       "abuse_score": score,
                       "vt_score": vt_score,
                       "country": country,
                       "reports": reports,
                       "final_risk": final_risk,
                       "decision_reason": reason,
                       })

    print(ip, score, vt_score, country, reports, final_risk, "|", reason)

print("\nDone. Results saved to result.csv")

