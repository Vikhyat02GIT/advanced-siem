from collections import defaultdict

failed_attempts = defaultdict(int)
alerted_levels = defaultdict(set)

def process_failed_login(ip):
    failed_attempts[ip] += 1
    count = failed_attempts[ip]

    # MEDIUM severity alert at 3 attempts
    if count == 3 and "MEDIUM" not in alerted_levels[ip]:
        alerted_levels[ip].add("MEDIUM")
        return {
            "attack": "SSH Brute Force (Early Stage)",
            "ip": ip,
            "severity": "MEDIUM"
        }

    # HIGH severity alert at 5 attempts
    if count == 5 and "HIGH" not in alerted_levels[ip]:
        alerted_levels[ip].add("HIGH")
        return {
            "attack": "SSH Brute Force",
            "ip": ip,
            "severity": "HIGH"
        }

    return None

