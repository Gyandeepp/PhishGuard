import re
import ipaddress
from urllib.parse import urlparse


SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "password",
    "update",
    "banking",
    "confirm",
    "wallet",
    "signin"
]

SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly"
}
def is_valid_public_domain(domain):

    if not domain or len(domain) > 253:
        return False

    # Public domains must contain at least one dot
    if "." not in domain:
        return False

    labels = domain.split(".")

    for label in labels:

        if not label or len(label) > 63:
            return False

        if label.startswith("-") or label.endswith("-"):
            return False

        if not re.fullmatch(r"[a-z0-9-]+", label):
            return False

    # Final domain label must contain at least 2 letters
    if not re.fullmatch(r"[a-z]{2,}", labels[-1]):
        return False

    return True

def analyze_url(url):

    result = {
        "url": url,
        "valid": False,
        "domain": "",
        "score": 0,
        "risk": "UNKNOWN",
        "reasons": []
    }

    if not isinstance(url, str) or not url.strip():
        result["reasons"].append("URL is empty")
        return result

    url = url.strip()

    if any(ord(char) < 32 for char in url):
        result["reasons"].append("URL contains control characters")
        return result

    if "://" not in url:
        url = "https://" + url

    try:
        parsed = urlparse(url)
        domain = parsed.hostname

        if not domain:
            result["reasons"].append("Missing domain")
            return result

        if parsed.scheme.lower() not in ("http", "https"):
            result["reasons"].append("Unsupported URL scheme")
            return result

        # Validate port and hostname parsing
        domain = domain.lower().rstrip(".")

        if not domain:
            result["reasons"].append("Missing domain")
            return result

        try:
            ipaddress.ip_address(domain)
            is_ip = True
        except ValueError:
            is_ip = False

        if not is_ip and not is_valid_public_domain(domain):
            result["reasons"].append("Invalid public domain format")
            return result

        result["valid"] = True
        result["url"] = url
        result["domain"] = domain 

    except (ValueError, UnicodeError):
        result["reasons"].append("Invalid URL structure")
        return result

    score = 0
    reasons = []

    def add_finding(points, message):
        nonlocal score
        if message not in reasons:
            score += points
            reasons.append(message)

    # IP address check
    try:
        ipaddress.ip_address(domain)
        add_finding(25, "URL uses an IP address instead of a domain")
    except ValueError:
        pass

    # Suspicious keywords in URL
    found_words = [
        word for word in SUSPICIOUS_WORDS
        if re.search(
            rf"(?<![a-z]){re.escape(word)}(?![a-z])",
            url.lower()
        )
    ]

    if found_words:
        add_finding(
            min(15, len(found_words) * 3),
            "Suspicious keywords detected: " + ", ".join(found_words)
        )

    # @ symbol
    if "@" in url:
        add_finding(20, "URL contains an @ symbol")

    # Subdomain check
    try:
        ipaddress.ip_address(domain)
        is_ip = True
    except ValueError:
        is_ip = False

    if not is_ip and len(domain.split(".")) > 3:
        add_finding(15, "Unusually many subdomains")

    # URL shortener
    if domain in SHORTENERS:
        add_finding(20, "URL uses a shortening service")

    # Hyphens
    if domain.count("-") >= 3:
        add_finding(10, "Domain contains excessive hyphens")

    # URL length
    if len(url) > 100:
        add_finding(10, "Unusually long URL")

    # HTTPS check
    if parsed.scheme.lower() != "https":
        add_finding(10, "URL does not use HTTPS")

    score = min(score, 100)

    if score >= 60:
        risk = "HIGH"
    elif score >= 30:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    result["score"] = score
    result["risk"] = risk
    result["reasons"] = reasons

    return result


if __name__ == "__main__":

    test_url = "https://example.com"

    result = analyze_url(test_url)

    print("\n===== PHISHGUARD V3.0 =====")

    for key, value in result.items():
        print(f"{key}: {value}")