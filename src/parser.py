import re
import os
from .detector import process_failed_login
from .database import save_alert
from .enrichment import enrich_ip
from .email_alert import send_email

from .detections.sudo_abuse import detect_sudo_abuse
from .detections.docker_abuse import detect_docker_abuse


# ---- PATH SETUP (CORRECT WAY) ----
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

AUTH_LOG = os.path.join(BASE_DIR, "logs", "auth.log")
DOCKER_LOG = os.path.join(BASE_DIR, "logs", "docker", "syslog")



def parse_auth_log():
    print("[+] SIEM running – monitoring logs...\n")

    # -------- AUTH LOG (SSH + SUDO) --------
    with open(AUTH_LOG, "r") as file:
        for line in file:

            # -------- SSH BRUTE FORCE DETECTION --------
            if "Failed password" in line:
                ip_match = re.search(r'from ([0-9a-fA-F:.]+)', line)
                if ip_match:
                    ip = ip_match.group(1)

                    # Normalize localhost
                    if ip == "::1":
                        ip = "127.0.0.1"

                    alert = process_failed_login(ip)

                    if alert:
                        geo = enrich_ip(ip)
                        alert.update(geo)
                        save_alert(alert)

                        if alert["severity"] == "HIGH":
                            send_email(alert)

                        print("\n🚨 ALERT GENERATED 🚨")
                        print(f"Attack Type : {alert['attack']}")
                        print(f"Source IP  : {alert['ip']}")
                        print(f"Country    : {alert.get('country')}")
                        print(f"City       : {alert.get('city')}")
                        print(f"Severity   : {alert['severity']}\n")

            # -------- SUDO ABUSE DETECTION --------
            sudo_alert = detect_sudo_abuse(line)
            if sudo_alert:
                sudo_alert["ip"] = "LOCAL"
                geo = enrich_ip("LOCAL")
                sudo_alert.update(geo)
                save_alert(sudo_alert)

                if sudo_alert["severity"] == "HIGH":
                    send_email(sudo_alert)

                print("\n🚨 ALERT GENERATED 🚨")
                print(f"Attack Type : {sudo_alert['attack']}")
                print(f"Severity   : {sudo_alert['severity']}\n")

    # -------- DOCKER LOG --------
    try:
        with open(DOCKER_LOG, "r") as file:
            for line in file:
                docker_alert = detect_docker_abuse(line)
                if docker_alert:
                    docker_alert["ip"] = "HOST"
                    geo = enrich_ip("LOCAL")
                    docker_alert.update(geo)
                    save_alert(docker_alert)

                    if docker_alert["severity"] == "HIGH":
                        send_email(docker_alert)

                    print("\n🚨 DOCKER ALERT GENERATED 🚨")
                    print(f"Attack Type : {docker_alert['attack']}")
                    print(f"Severity   : {docker_alert['severity']}\n")

    except FileNotFoundError:
        print("[!] Docker log not found – skipping Docker detection")


if __name__ == "__main__":
    parse_auth_log()
