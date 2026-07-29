# url_checker.py
# Siddhartha Raj Basnet | Student ID: 260120 |Coventry ID: 17618607 | ST4017CMD | July 2026

import re
from urllib.parse import urlparse

# Weights are based on how rarely each feature appears in
# legitimate URLs. IP-as-host and @ symbol almost never show
# up on real sites, so they score highest.
WEIGHTS = {
    "ip_address_host":     3,
    "no_https":            2,
    "at_symbol":           3,
    "many_subdomains":     2,
    "url_shortener":       2,
    "suspicious_keywords": 2,
    "long_url":            1,
    "many_hyphens":        1,
    "suspicious_tld":      2,
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co",
    "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly"
}

SUSPICIOUS_KEYWORDS = {
    "login", "verify", "update", "secure", "account",
    "bank", "confirm", "signin", "password", "billing"
}

# Free/anonymous TLDs that are massively over-represented in phishing
SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".club"
}

# Compile once — this runs on every URL so we don't want re.match()
# recompiling the pattern on every single call
IP_PATTERN = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")


def is_ip(host):
    return bool(IP_PATTERN.match(host))


def check_url(url):
    flags = []

    # urlparse block blank domains like "google.com" with no scheme,
    # so we prepend http:// just to make the parser happy
    target = url if "://" in url else "http://" + url
    parsed = urlparse(target)
    host = parsed.hostname or ""

    if is_ip(host):
        flags.append(("IP address used as hostname", WEIGHTS["ip_address_host"]))

    if parsed.scheme != "https":
        flags.append(("No HTTPS", WEIGHTS["no_https"]))

    if "@" in url:
        # Browsers treat everything before @ as credentials and silently
        # redirect to what comes after — a classic phishing misdirection
        flags.append(("@ symbol present", WEIGHTS["at_symbol"]))

    if host.count(".") > 3:
        flags.append(("Excessive subdomains", WEIGHTS["many_subdomains"]))

    if any(s in host for s in SHORTENERS):
        flags.append(("Known URL shortener", WEIGHTS["url_shortener"]))

    if any(word in url.lower() for word in SUSPICIOUS_KEYWORDS):
        flags.append(("Suspicious keyword in URL", WEIGHTS["suspicious_keywords"]))

    if len(url) > 75:
        flags.append(("Unusually long URL", WEIGHTS["long_url"]))

    if host.count("-") >= 2:
        flags.append(("Multiple hyphens in domain", WEIGHTS["many_hyphens"]))

    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        flags.append(("Suspicious TLD", WEIGHTS["suspicious_tld"]))

    score = sum(pts for _, pts in flags)
    return {
        "url":     url,
        "host":    host,
        "flags":   flags,
        "score":   score,
        "verdict": verdict(score),
    }


def verdict(score):
    if score == 0:    return "SAFE"
    if score <= 4:    return "LOW RISK"
    if score <= 8:    return "SUSPICIOUS"
    return "DANGEROUS"


def print_result(result):
    print("\n" + "=" * 54)
    print(f"URL:     {result['url']}")
    print(f"Host:    {result['host']}")
    print(f"Score:   {result['score']}")
    print(f"Verdict: {result['verdict']}")
    print("-" * 54)
    if result["flags"]:
        for reason, pts in result["flags"]:
            print(f"  - {reason} (+{pts})")
    else:
        print("  No issues found.")
    print("=" * 54)


def run_batch(path):
    try:
        with open(path) as f:
            urls = [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print(f"File not found: {path}")
        return

    results = [check_url(u) for u in urls]
    for r in results:
        print_result(r)

    print("\nSummary")
    print("-" * 54)
    for r in results:
        print(f"  {r['verdict']:<12} ({r['score']} pts)  {r['url']}")


def main():
    print("\nURL Safety Checker")
    while True:
        print("\n  1. Check a URL")
        print("  2. Check from file")
        print("  3. Quit")
        choice = input("\n> ").strip()

        if choice == "1":
            url = input("URL: ").strip()
            if url:
                print_result(check_url(url))
        elif choice == "2":
            path = input("File path: ").strip()
            run_batch(path)
        elif choice == "3":
            break
        else:
            print("Enter 1, 2, or 3.")


if __name__ == "__main__":
    main()