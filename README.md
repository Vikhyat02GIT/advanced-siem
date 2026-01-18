# Advanced SIEM (SOC-Grade)

A modular, containerized SIEM built in Python for detecting Linux host and container security threats.

## 🚀 Features
- SSH brute-force detection
- Sudo abuse detection
- Docker/container privilege abuse detection
- Severity-based alerting (MEDIUM / HIGH)
- Geo-IP enrichment
- Email alerts for high-severity incidents
- Web-based SOC dashboard (Flask)
- Fully containerized using Podman/Docker

## 🧱 Architecture
- Log ingestion from Linux auth logs and Docker daemon logs
- Rule-based detection engine
- SQLite for alert persistence
- Flask dashboard for visualization

## 🛠 Tech Stack
- Python 3
- Flask
- SQLite
- GeoIP
- Docker / Podman

## ▶️ Running the Project
```bash
podman-compose up --build
