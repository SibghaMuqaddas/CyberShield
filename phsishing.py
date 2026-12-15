
import re
import os
import base64
import socket
import requests
import dns.resolver
import tldextract

from urllib.parse import urlparse
from datetime import datetime, timezone

# =========================================
# API KEYS
# =========================================

GOOGLE_API_KEY = ""
VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")

HEADERS = {
    "User-Agent": "RealPhishingDetector/1.0"
}

TIMEOUT = 15

extractor = tldextract.TLDExtract(
    suffix_list_urls=()
)


# =========================================
# INPUT IDENTIFICATION
# =========================================

def identify_input(value):

    if re.match(
        r"^[^@\s]+@[^@\s]+\.[^@\s]+$", value
    ):
        return "EMAIL"

    return "URL"


def get_domain(value, kind):

    if kind == "EMAIL":
        return value.rsplit("@", 1)[1].lower()

    if "://" not in value:
        value = "https://" + value

    parsed = urlparse(value)

    return (
        parsed.hostname.lower()
        if parsed.hostname else None
    )


def get_root_domain(domain):

    result = extractor(domain)

    if result.domain and result.suffix:
        return result.top_domain_under_public_suffix

    return domain


# =========================================
# DNS INVESTIGATION
# =========================================

def dns_check(domain):

    results = {}

    try:
        socket.getaddrinfo(domain, None)
        results["DNS"] = "FOUND"

    except socket.gaierror:
        results["DNS"] = "NOT FOUND"

    for record in ["MX", "TXT"]:

        try:

            answers = dns.resolver.resolve(
                domain, record, lifetime=8
            )

            if record == "MX":

                results["MX"] = [
                    str(x.exchange) for x in answers
                ]

            else:

                results["TXT"] = [
                    x.to_text().strip('"')
                    for x in answers
                ]

        except Exception:
            results[record] = []

    txt_records = " ".join(
        results.get("TXT", [])
    )

    results["SPF"] = (
        "FOUND" if "v=spf1" in txt_records
        else "NOT FOUND"
    )

    try:

        answers = dns.resolver.resolve(
            "_dmarc." + domain,
            "TXT",
            lifetime=8
        )

        records = [
            x.to_text() for x in answers
        ]

        results["DMARC"] = (
            "FOUND"
            if any("v=DMARC1" in x for x in records)
            else "NOT FOUND"
        )

    except Exception:
        results["DMARC"] = "NOT FOUND"

    return results


# =========================================
# RDAP REGISTRATION CHECK
# =========================================

def rdap_check(domain):

    result = {
        "status": "UNKNOWN",
        "age_days": None,
        "creation_date": None
    }

    try:

        response = requests.get(
            f"https://rdap.org/domain/{domain}",
            timeout=TIMEOUT,
            headers=HEADERS
        )

        if response.status_code != 200:

            result["status"] = "NOT VERIFIED"
            return result

        data = response.json()

        result["status"] = "REGISTERED"

        for event in data.get("events", []):

            if event.get("eventAction") in [
                "registration",
                "registered"
            ]:

                date = datetime.fromisoformat(
                    event["eventDate"].replace(
                        "Z", "+00:00"
                    )
                )

                if date.tzinfo is None:

                    date = date.replace(
                        tzinfo=timezone.utc
                    )

                result["creation_date"] = str(date)

                result["age_days"] = (
                    datetime.now(timezone.utc) - date
                ).days

                break

    except Exception as error:

        result["status"] = "ERROR: " + str(error)

    return result


# =========================================
# GOOGLE SAFE BROWSING
# =========================================

def google_check(url):

    if not GOOGLE_API_KEY:
        return {"status": "API KEY MISSING"}

    endpoint = (
        "https://safebrowsing.googleapis.com/"
        "v5/urls:search"
    )

    try:

        response = requests.get(
            endpoint,
            params={
                "key": GOOGLE_API_KEY,
                "urls": url
            },
            timeout=TIMEOUT
        )

        response.raise_for_status()

        data = response.json()

        threats = data.get("threats", [])

        if threats:

            return {
                "status": "THREAT FOUND",
                "details": threats
            }

        return {
            "status": "NO KNOWN THREAT FOUND"
        }

    except Exception as error:

        return {
            "status": "ERROR: " + str(error)
        }


# =========================================
# VIRUSTOTAL DOMAIN CHECK
# =========================================

def vt_domain_check(domain):

    if not VT_API_KEY:
        return {"status": "API KEY MISSING"}

    try:

        response = requests.get(
            f"https://www.virustotal.com/api/v3/domains/{domain}",
            headers={
                "x-apikey": VT_API_KEY
            },
            timeout=TIMEOUT
        )

        response.raise_for_status()

        attributes = response.json()[
            "data"
        ]["attributes"]

        stats = attributes.get(
            "last_analysis_stats", {}
        )

        return {
            "status": "REPORT FOUND",
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "reputation": attributes.get("reputation"),
            "categories": attributes.get("categories", {})
        }

    except requests.HTTPError as error:

        code = error.response.status_code

        if code == 404:

            return {
                "status": "NO DOMAIN REPORT"
            }

        return {
            "status": f"API ERROR: {code}"
        }

    except Exception as error:

        return {
            "status": "ERROR: " + str(error)
        }


# =========================================
# VIRUSTOTAL URL CHECK
# =========================================

def vt_url_check(url):

    if not VT_API_KEY:
        return {"status": "API KEY MISSING"}

    encoded = base64.urlsafe_b64encode(
        url.encode()
    ).decode().rstrip("=")

    try:

        response = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{encoded}",
            headers={
                "x-apikey": VT_API_KEY
            },
            timeout=TIMEOUT
        )

        response.raise_for_status()

        attributes = response.json()[
            "data"
        ]["attributes"]

        stats = attributes.get(
            "last_analysis_stats", {}
        )

        return {
            "status": "REPORT FOUND",
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "reputation": attributes.get("reputation")
        }

    except requests.HTTPError as error:

        if error.response.status_code == 404:

            return {
                "status": "NO URL REPORT"
            }

        return {
            "status": (
                f"API ERROR: {error.response.status_code}"
            )
        }

    except Exception as error:

        return {
            "status": "ERROR: " + str(error)
        }


# =========================================
# REPORT DISPLAY
# =========================================

def display_result(title, data):

    print("\n" + title)

    for key, value in data.items():

        print(f"{key}: {value}")


# =========================================
# FINAL VERDICT
# =========================================

def determine_verdict(results):

    reasons = []

    google = results.get("Google", {})
    vt = results.get("VirusTotal", {})
    vt_url = results.get("VirusTotal URL", {})
    rdap = results.get("RDAP", {})
    dns = results.get("DNS", {})

    confirmed = False
    suspicious = False

    if google.get("status") == "THREAT FOUND":

        confirmed = True

        reasons.append(
            "Google Safe Browsing reported a known threat."
        )

    for report_name, report in [
        ("VirusTotal domain", vt),
        ("VirusTotal URL", vt_url)
    ]:

        if report.get("malicious", 0) > 0:

            confirmed = True

            reasons.append(
                f"{report_name} reported malicious detections."
            )

        if report.get("suspicious", 0) > 0:

            suspicious = True

            reasons.append(
                f"{report_name} reported suspicious detections."
            )

    if rdap.get("age_days") is not None:

        if rdap["age_days"] < 90:

            suspicious = True

            reasons.append(
                "Domain registration is less than 90 days old."
            )

    if dns.get("DNS") == "NOT FOUND":

        suspicious = True

        reasons.append(
            "Domain could not be resolved through DNS."
        )

    if not reasons:

        reasons.append(
            "No strong threat indicators were found. "
            "This does not prove safety."
        )

    if confirmed:

        verdict = "KNOWN MALICIOUS INDICATORS FOUND"

    elif suspicious:

        verdict = "SUSPICIOUS - NEEDS REVIEW"

    elif (
        google.get("status") == "NO KNOWN THREAT FOUND"
        or vt.get("status") == "REPORT FOUND"
        or vt_url.get("status") == "REPORT FOUND"
    ):

        verdict = "NO KNOWN THREAT FOUND - NOT GUARANTEED SAFE"

    else:

        verdict = "INSUFFICIENT DATA"

    return verdict, reasons


# =========================================
# MAIN SCANNER
# =========================================

def scan(value):

    kind = identify_input(value)

    domain = get_domain(value, kind)

    if not domain:

        print("Invalid input.")
        return

    root = get_root_domain(domain)

    print("\n" + "=" * 55)
    print("     REAL EMAIL & URL THREAT INVESTIGATION")
    print("=" * 55)

    print("Input type:", kind)
    print("Domain:", domain)
    print("Registered domain:", root)

    results = {}

    print("\nInvestigating DNS...")

    results["DNS"] = dns_check(domain)

    display_result(
        "DNS REPORT",
        results["DNS"]
    )

    print("\nInvestigating domain registration...")

    results["RDAP"] = rdap_check(root)

    display_result(
        "RDAP REPORT",
        results["RDAP"]
    )

    print("\nInvestigating VirusTotal domain reputation...")

    results["VirusTotal"] = vt_domain_check(root)

    display_result(
        "VIRUSTOTAL DOMAIN REPORT",
        results["VirusTotal"]
    )

    if kind == "URL":

        url = value

        if "://" not in url:
            url = "https://" + url

        print("\nChecking Google Safe Browsing...")

        results["Google"] = google_check(url)

        display_result(
            "GOOGLE SAFE BROWSING REPORT",
            results["Google"]
        )

        print("\nChecking VirusTotal URL...")

        results["VirusTotal URL"] = vt_url_check(url)

        display_result(
            "VIRUSTOTAL URL REPORT",
            results["VirusTotal URL"]
        )

    verdict, reasons = determine_verdict(results)

    print("\n" + "=" * 55)
    print("             FINAL ANALYSIS")
    print("=" * 55)

    print("Input:", value)
    print("Type:", kind)
    print("Domain:", domain)
    print("VERDICT:", verdict)

    print("\nWHY THIS RESULT?")

    for number, reason in enumerate(reasons, 1):

        print(f"{number}. {reason}")

    if kind == "EMAIL":

        print(
            "\nOnly the email domain was investigated. "
            "The sender and message content were not authenticated."
        )

    print(
        "\nA clean database result does not guarantee safety."
    )

    print("=" * 55)


# =========================================
# USER MENU
# =========================================

def main():

    while True:

        print("\n")
        print("=" * 45)
        print("       EMAIL & URL PHISHING DETECTOR")
        print("=" * 45)

        print("1. Scan Email or URL")
        print("2. Exit")

        choice = input("\nChoose: ").strip()

        if choice == "1":

            value = input(
                "\nPaste Email or URL: "
            ).strip()

            if value:

                try:
                    scan(value)

                except Exception as error:

                    print(
                        "Unexpected error:", error
                    )

        elif choice == "2":

            print("Goodbye.")
            break

        else:

            print("Invalid choice. Try again.")


if __name__ == "__main__":
    main()
