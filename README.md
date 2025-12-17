# IP Reputation Analyzer (SOC IP Intelligence Pipeline)

A Python-based **SOC-style IP reputation analysis pipeline** that enriches observed IP addresses with multiple threat intelligence sources, performs explainable risk scoring, reduces alert noise, and generates actionable response artifacts.

This project simulates how a Security Operations Center (SOC) analyst automates IP triage using **AbuseIPDB** (historical/community intelligence) and **VirusTotal** (multi-engine detection).

---

## 🔍 What This Project Does

* Ingests a list of observed IP addresses from a CSV file
* Enriches each IP using:

  * **AbuseIPDB** (abuse confidence, reports, geolocation)
  * **VirusTotal** (malicious detections across security vendors)
* Applies **risk fusion logic** to classify IPs as **LOW / MEDIUM / HIGH**
* Generates **human-readable decision reasons** for each verdict
* Reduces SOC noise by automatically filtering LOW-risk IPs
* Produces actionable outputs:

  * `result.csv` — auditable analysis results
  * `blocklist.txt` — auto-generated blocklist for HIGH-risk IPs

---

## 🧠 SOC Design Principles Demonstrated

* **Multi-source threat intelligence enrichment**
* **Explainable security decisions** (not just scores)
* **Noise reduction** (analysts focus only on MEDIUM / HIGH)
* **SOAR-style automation** (analysis → response)
* **Secure secret handling** using environment variables

---

## 📁 Project Structure

```
ip_checker/
├── check_ip.py          # Main analysis pipeline
├── ips.csv              # Sample input IP list
├── examples/
│   ├── result.csv       # Example analysis output
│   └── blocklist.txt    # Example auto-generated blocklist
├── README.md
└── .gitignore
```

---

## ⚙️ Requirements

* Python 3.8+
* `requests` library

Install dependencies:

```bash
pip install requests
```

---

## 🔐 API Keys Setup

This project requires API keys for threat intelligence services.

### AbuseIPDB (required)

```bash
export ABUSEIPDB_API_KEY="your_abuseipdb_key"
```

### VirusTotal (optional but recommended)

```bash
export VT_API_KEY="your_virustotal_key"
```

> ⚠️ API keys are **never hard-coded** and are excluded via `.gitignore`.

---

## ▶️ How to Run

From the project directory:

```bash
python3 check_ip.py --input ips.csv --output result.csv
```

### Expected Behavior

* LOW-risk IPs are silently filtered out
* MEDIUM / HIGH-risk IPs are written to `result.csv`
* HIGH-risk IPs are additionally written to `blocklist.txt`

---

## 📊 Output Examples

### `result.csv`

```csv
ip,abuse_score,vt_score,country,reports,final_risk,decision_reason
185.220.101.1,100,12,DE,183,HIGH,"High AbuseIPDB score (100) AND VirusTotal malicious detections (12)"
```

### `blocklist.txt`

```text
# Auto-generated blocklist
# Generated at: 2025-12-14

185.220.101.1
```

---

## 🚀 Future Enhancements

* ASN / hosting provider classification
* Automatic firewall or SOAR API integration
* Retry & backoff handling for API rate limits
* Ingest IPs directly from SIEM / firewall logs

---

## 👤 Author--Qian Zhu

Created as a hands-on SOC automation project to demonstrate Blue Team analysis, threat intelligence fusion, and response-driven security engineering.

---

## 📜 Disclaimer

This project is for educational and defensive security purposes only.
