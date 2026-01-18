def detect_docker_abuse(line):
    if "--privileged" in line:
        return {
            "attack": "Privileged Docker Container Started",
            "severity": "HIGH"
        }

    if "docker.sock" in line:
        return {
            "attack": "Docker Socket Access Attempt",
            "severity": "HIGH"
        }

    return None
