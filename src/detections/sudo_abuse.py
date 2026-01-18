def detect_sudo_abuse(line):
    if "sudo" in line and "authentication failure" in line:
        return {
            "attack": "Sudo Authentication Failure",
            "severity": "MEDIUM"
        }

    if "user NOT in sudoers" in line:
        return {
            "attack": "Unauthorized Sudo Attempt",
            "severity": "HIGH"
        }

    return None
