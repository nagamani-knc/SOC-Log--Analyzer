
# SOC Log Analyzer – Threat Detection System

## About the Project

SOC Log Analyzer is a cybersecurity project developed using Python. It analyzes SSH authentication logs to identify suspicious login activities and possible brute-force attacks.

The main goal of this project is to help understand how a SOC analyst monitors security events, investigates suspicious IP addresses and identifies potential threats.

## Project Features

1. Analyzes SSH authentication logs.
2. Identifies failed and successful login attempts.
3. Detects possible brute-force attacks.
4. Monitors repeated failed logins within a time period.
5. Identifies suspicious IP addresses.
6. Checks public IP reputation using the IP-DB API.
7. Performs automatic IP investigation.
8. Calculates risk scores based on login activity.
9. Generates security reports in CSV format.
10. Creates PDF investigation reports.
11. Displays security information through a Streamlit dashboard.

## Technologies Used

Python, Pandas, Streamlit, Requests, IP-DB API and ReportLab.

## Project Structure

text
SOC-Log-Analyzer/,
analyzer.py,
dashboard.py,
 logs/,
 sample_auth.log,
reports/,
 security_report.csv,
login_timeline.csv,
time_based_alerts.csv

 README.md


## How to Run the Project

First, install the required Python libraries.

bash
pip install streamlit pandas requests python-dotenv reportlab


Run the log analyzer.

bash
python analyzer.py


Start the security dashboard.

bash
python -m streamlit run dashboard.py


Open the local dashboard in your browser at:

http://localhost:8501

## What I Learned

While developing this project, I learned how to analyze authentication logs, identify suspicious login patterns, detect possible brute-force attacks and investigate IP addresses.

I also gained practical experience working with Python, Streamlit, external APIs and security report generation.

## Author

Nagamani KN

B.Tech Graduate in Computer Science and Engineering (Cyber Security)

Interested in Cybersecurity, SOC Operations, Threat Detection and Vulnerability Assessment.
## Dashboard Preview

[SOC Security Dashboard](soc-dashboard.png)
