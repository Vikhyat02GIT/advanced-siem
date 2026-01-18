import geoip2.database
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GEOIP_DB = os.path.join(BASE_DIR, "geoip", "GeoIP.mmdb")

def enrich_ip(ip):
    # Local / internal addresses
    if ip in ["127.0.0.1", "::1", "LOCAL", "HOST"]:
        return {
            "country": "Local",
            "city": "Localhost"
        }

    try:
        with geoip2.database.Reader(GEOIP_DB) as reader:
            response = reader.city(ip)
            return {
                "country": response.country.name or "Unknown",
                "city": response.city.name or "Unknown"
            }
    except Exception:
        return {
            "country": "Unknown",
            "city": "Unknown"
        }
