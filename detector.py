from urllib.parse import urlparse
import ipaddress
import re

SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "verification", "account", "update",
    "secure", "security", "password", "confirm", "bank", "wallet", "authenticate"
]

def is_ip_address(hostname):
    try:
        ipaddress.ip_address(hostname)
        return True
    except (ValueError, TypeError):
        return False

def analyze_url(url):
    score = 0
    checks = []
    indicators = []

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
    except Exception:
        return {"url": url, "score": 100, "classification": "INVALID URL",
                "domain": "N/A", "scheme": "N/A", "path": "N/A",
                "indicators": ["Unable to parse URL"], "checks": []}

    if not hostname:
        return {"url": url, "score": 100, "classification": "INVALID URL",
                "domain": "N/A", "scheme": parsed.scheme, "path": parsed.path,
                "indicators": ["No valid domain found"], "checks": []}

    def add_check(label, passed, detail, points=0):
        nonlocal score
        checks.append({"label": label, "status": "pass" if passed else "warn", "detail": detail})
        if not passed and points:
            score += points
            indicators.append(detail)

    add_check("HTTPS encryption", parsed.scheme == "https",
              "HTTPS is enabled" if parsed.scheme == "https" else "Website does not use HTTPS", 20)
    ip_found = is_ip_address(hostname)
    add_check("Domain format", not ip_found,
              "Domain name is used" if not ip_found else "URL uses an IP address instead of a domain", 30)
    add_check("URL contains @", "@" not in url,
              "No @ symbol found" if "@" not in url else "@ symbol found in URL", 25)
    add_check("URL length", len(url) <= 100,
              "URL length looks normal" if len(url) <= 100 else "Unusually long URL", 10)

    found_words = [word for word in SUSPICIOUS_WORDS if word in url.lower()]
    checks.append({"label": "Suspicious keywords", "status": "warn" if found_words else "pass",
                  "detail": ("Keywords found: " + ", ".join(found_words)) if found_words else "No common suspicious keywords found"})
    if found_words:
        score += min(len(found_words) * 5, 20)
        indicators.append("Suspicious keywords: " + ", ".join(found_words))

    subdomains = hostname.count(".")
    add_check("Subdomain count", subdomains < 3,
              "Subdomain structure looks normal" if subdomains < 3 else "Large number of subdomains", 15)
    add_check("Hyphen count", hostname.count("-") < 3,
              "Domain hyphen count looks normal" if hostname.count("-") < 3 else "Many hyphens in domain", 10)
    encoded = bool(re.search(r"%[0-9a-fA-F]{2}", url))
    add_check("Encoded characters", not encoded,
              "Encoded characters detected" if encoded else "No encoded characters detected", 5)
    multiple_slashes = "//" in parsed.path
    add_check("Path structure", not multiple_slashes,
              "Multiple slashes in URL path" if multiple_slashes else "Path structure looks normal", 10)

    score = min(score, 100)
    classification = "LOW RISK" if score <= 30 else "SUSPICIOUS" if score <= 60 else "HIGHLY SUSPICIOUS"
    return {"url": url, "domain": hostname, "scheme": parsed.scheme, "path": parsed.path or "/",
            "score": score, "classification": classification, "indicators": indicators, "checks": checks}
