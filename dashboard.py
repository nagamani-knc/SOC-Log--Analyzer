
from io import BytesIO
import streamlit as st
import pandas as pd
import os
import requests
import ipaddress

from pathlib import Path
from dotenv import load_dotenv
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

# Load API key securely
load_dotenv(
    dotenv_path=Path(__file__).resolve().parent / ".env"
)

# Page Configuration
st.set_page_config(
    page_title="SOC Security Dashboard",
    page_icon="🛡️",
    layout="wide"
)

# Dashboard Title
st.title("🛡️ SOC Security Dashboard")
st.write("SSH Login Threat Detection System")

# Load Reports
df = pd.read_csv("reports/security_report.csv")
timeline_df = pd.read_csv("reports/login_timeline.csv")
time_alert_df = pd.read_csv("reports/time_based_alerts.csv")

# Calculate Statistics
total_failed = int(df["Failed Logins"].sum())
total_successful = int(df["Successful Logins"].sum())
total_logins = total_failed + total_successful

suspicious = df[
    df["Status"].isin(["HIGH", "CRITICAL", "MIXED ACTIVITY"])
]

critical_count = int((df["Status"] == "CRITICAL").sum())
high_count = int((df["Status"] == "HIGH").sum())
mixed_count = int((df["Status"] == "MIXED ACTIVITY").sum())

# 1. Security Statistics
st.subheader("📊 Security Statistics")

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Logins", total_logins)
col2.metric("Failed Logins", total_failed)
col3.metric("Successful Logins", total_successful)
col4.metric("Suspicious IPs", len(suspicious))

st.divider()

# 2. Security Alert Summary
st.subheader("🚨 Security Alert Summary")

if critical_count > 0:
    st.error(f"CRITICAL: {critical_count} IP address(es) detected!")
elif high_count > 0:
    st.warning(f"HIGH: {high_count} IP address(es) detected!")
else:
    st.success("No high or critical threats detected.")

# 3. Time-Based Brute-Force Alerts
st.subheader("⏱️ Time-Based Brute-Force Alerts")

if not time_alert_df.empty:
    st.error("Time-based brute-force activity detected!")
    st.dataframe(time_alert_df, width="stretch")
else:
    st.success("No time-based brute-force alerts detected.")

st.divider()

# 4. Security Severity Overview
st.subheader("Security Severity Overview")

severity_counts = df["Status"].value_counts()
st.bar_chart(severity_counts)

# 5. Security Report
st.subheader("Security Report")
st.dataframe(df, width="stretch")

st.divider()

# 6. Login Activity
st.subheader("Login Activity")

chart_data = pd.DataFrame({
    "Login Type": ["Failed", "Successful"],
    "Count": [total_failed, total_successful]
})

st.bar_chart(chart_data.set_index("Login Type"))

# 7. Login Timeline Analysis
st.subheader("Login Timeline Analysis")

st.dataframe(timeline_df, width="stretch")

st.bar_chart(
    timeline_df["Login Type"].value_counts()
)

st.download_button(
    label="Download Login Timeline",
    data=timeline_df.to_csv(index=False),
    file_name="login_timeline.csv",
    mime="text/csv"
)

# 8. Failed Login Trend Analysis
st.subheader("Failed Login Trend Analysis")

failed_trend = (
    timeline_df[timeline_df["Login Type"] == "Failed"]
    .groupby("IP Address")
    .size()
    .reset_index(name="Failed Attempts")
)

if not failed_trend.empty:
    st.bar_chart(failed_trend.set_index("IP Address"))
else:
    st.info("No failed login records found.")

st.divider()

# 9. Suspicious IP Addresses
st.subheader("Suspicious IP Addresses")

if not suspicious.empty:
    st.warning(
        "Suspicious login activity detected! Investigation required."
    )
    st.dataframe(suspicious, width="stretch")
else:
    st.success("No suspicious activity detected.")

# 10. Investigation Summary
st.subheader("Investigation Summary")

col1, col2, col3 = st.columns(3)

col1.metric("Critical IPs", critical_count)
col2.metric("High Risk IPs", high_count)
col3.metric("Mixed Activity IPs", mixed_count)

st.divider()

# 11. IP Threat Investigation
st.subheader("🔍 IP Threat Investigation")

search_ip = st.text_input(
    "Enter IP Address to investigate",
    key="search_ip"
)

if search_ip:
    result = df[df["IP Address"] == search_ip.strip()]

    if not result.empty:
        st.success("IP Address found!")

        st.write("### Investigation Details")

        st.write("IP Address:", result["IP Address"].iloc[0])
        st.write(
            "Failed Logins:",
            int(result["Failed Logins"].iloc[0])
        )
        st.write(
            "Successful Logins:",
            int(result["Successful Logins"].iloc[0])
        )
        st.write(
            "Threat Level:",
            result["Status"].iloc[0]
        )

        st.dataframe(result, width="stretch")

        ip_timeline = timeline_df[
            timeline_df["IP Address"] == search_ip.strip()
        ]

        st.write("### Login Event History")
        st.dataframe(ip_timeline, width="stretch")

    else:
        st.error("IP Address not found in the security report.")

# 12. Export Investigation Results
st.subheader("📥 Export Investigation Results")

if not suspicious.empty:
    csv_data = suspicious.to_csv(index=False).encode("utf-8")

    st.download_button(
        label="Download Suspicious IP Report",
        data=csv_data,
        file_name="suspicious_ip_report.csv",
        mime="text/csv"
    )
else:
    st.info("No suspicious IP records available for export.")

# 13. IP Reputation Checker
st.divider()
st.subheader("🌐 IP Reputation Checker")

st.write(
    "Check public IP addresses using external IP-DB threat intelligence."
)

ip_to_check = st.text_input(
    "Enter a public IP address",
    placeholder="Example: 8.8.8.8",
    key="reputation_ip"
)

if st.button("Check IP Reputation"):

    api_key = os.getenv("IPDB_API_KEY")

    if not api_key:
        st.error("API key not found. Check your .env file.")

    elif not ip_to_check.strip():
        st.warning("Please enter an IP address.")

    else:
        try:
            address = ipaddress.ip_address(ip_to_check.strip())

            if not address.is_global:
                st.warning("Please enter a public IP address.")

            else:
                with st.spinner("Checking IP reputation..."):

                    url = f"https://api.ip-db.com/v1/check/{address}"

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

                st.success("IP reputation retrieved successfully!")

                st.write("### IP Reputation Report")

                col1, col2, col3 = st.columns(3)

                col1.metric(
                    "Abuse Confidence Score",
                    data.get("abuseConfidenceScore", "N/A")
                )

                col2.metric(
                    "Risk Level",
                    data.get("scoreLabel", "N/A")
                )

                col3.metric(
                    "Total Reports",
                    data.get("totalReports", "N/A")
                )

                st.write(
                    "IP Address:",
                    data.get("ipAddress", str(address))
                )

                st.write(
                    "Country:",
                    data.get("countryName", "N/A")
                )

                st.write(
                    "ISP:",
                    data.get("isp", "N/A")
                )

                st.write(
                    "Network Type:",
                    data.get("networkType", "N/A")
                )

                st.write(
                    "Blacklist Sources:",
                    data.get("blacklistSources", [])
                )

        except ValueError:
            st.error("Enter a valid IP address.")

        except requests.exceptions.RequestException as error:
            st.error(f"API request failed: {error}")

        except requests.exceptions.JSONDecodeError:
            st.error("The API returned an invalid response.")

# 14. Automatic Threat Investigation
st.divider()
st.subheader("🕵️ Automatic Threat Investigation")

investigation_ip = st.text_input(
    "Enter IP address for complete investigation",
    placeholder="Example: 203.0.113.45",
    key="automatic_investigation_ip"
)

if st.button("Run Threat Investigation"):

    if not investigation_ip.strip():
        st.warning("Please enter an IP address.")

    else:
        selected_ip = investigation_ip.strip()

        result = df[df["IP Address"] == selected_ip]

        if result.empty:
            st.error("IP address not found in security report.")

        else:
            failed = int(result["Failed Logins"].iloc[0])
            successful = int(result["Successful Logins"].iloc[0])
            threat = result["Status"].iloc[0]

            st.write("### Investigation Results")

            col1, col2, col3 = st.columns(3)

            col1.metric("Failed Logins", failed)
            col2.metric("Successful Logins", successful)
            col3.metric("Threat Level", threat)

            ip_events = timeline_df[
                timeline_df["IP Address"] == selected_ip
            ]

            st.write("### Login Activity")
            st.dataframe(ip_events, width="stretch")

            # Investigation Risk Score
            risk_score = 0
            risk_score += min(failed * 15, 60)

            if successful > 0 and failed > 0:
                risk_score += 20

            if threat == "CRITICAL":
                risk_score += 20
            elif threat == "HIGH":
                risk_score += 10

            risk_score = min(risk_score, 100)

            st.write("### Investigation Risk Score")
            st.progress(risk_score / 100)

            st.metric(
                "Risk Score",
                f"{risk_score}/100"
            )

            if risk_score >= 80:
                st.error("Critical Risk")
            elif risk_score >= 50:
                st.warning("High Risk")
            elif risk_score >= 20:
                st.info("Medium Risk")
            else:
                st.success("Low Risk")

            st.write("### Investigation Conclusion")

            if threat == "CRITICAL":
                st.error(
                    "Critical activity detected. Immediate investigation required."
                )
            elif threat == "HIGH":
                st.warning(
                    "High-risk login activity detected. Investigate this IP."
                )
            elif threat == "MIXED ACTIVITY":
                st.warning(
                    "Both failed and successful logins detected. "
                    "Review the login history."
                )
            else:
                st.success(
                    "No high or critical login activity detected."
                )

            st.info(
                "This investigation uses the SSH authentication log data "
                "available in the project."
            )

            # Generate PDF Investigation Report
            pdf_buffer = BytesIO()
            pdf = canvas.Canvas(pdf_buffer, pagesize=A4)

            pdf.setTitle("SOC Investigation Report")

            pdf.drawString(50, 800, "SOC SECURITY INVESTIGATION REPORT")
            pdf.drawString(50, 770, f"IP Address: {selected_ip}")
            pdf.drawString(50, 745, f"Failed Logins: {failed}")
            pdf.drawString(50, 720, f"Successful Logins: {successful}")
            pdf.drawString(50, 695, f"Threat Level: {threat}")
            pdf.drawString(50, 670, f"Risk Score: {risk_score}/100")

            pdf.drawString(50, 630, "LOGIN EVENT HISTORY")

            y_position = 600

            for _, event in ip_events.iterrows():

                event_text = (
                    f"{event['Timestamp']} | "
                    f"{event['Login Type']}"
                )

                if y_position < 50:
                    pdf.showPage()
                    y_position = 800

                pdf.drawString(50, y_position, event_text)
                y_position -= 20

            pdf.drawString(
                50,
                y_position - 20,
                "Report generated by SOC Log Analyzer"
            )

            pdf.save()
            pdf_buffer.seek(0)

            st.download_button(
                label="📄 Download PDF Investigation Report",
                data=pdf_buffer.getvalue(),
                file_name=f"SOC_Investigation_{selected_ip}.pdf",
                mime="application/pdf"
            )

# Footer
st.divider()
st.caption("SOC Log Analyzer | Cybersecurity Learning Project")
