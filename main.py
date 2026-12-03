import requests
import socket
import ssl
import time
import html
from datetime import datetime
from urllib.parse import urlparse

ONE_YEAR = 31536000
SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
SESSION_HINTS = ["sess", "sid", "token", "auth"]
SEVERITY_COLORS = {"High": "#c0392b", "Medium": "#e67e22", "Low": "#f1c40f", "Info": "#3498db"}

HEADER_RULES = {
    "Strict-Transport-Security": {
        "severity": "Medium",
        "impact": "Browsers are not told to always use HTTPS, so a first visit could be downgraded to HTTP.",
        "fix": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
    },
    "Content-Security-Policy": {
        "severity": "Medium",
        "impact": "The browser has no rules about which scripts and resources may load, which makes script injection easier.",
        "fix": "Define a Content-Security-Policy, starting with default-src 'self' and adding only what the site needs.",
    },
    "X-Frame-Options": {
        "severity": "Low",
        "impact": "Other sites may be able to show this page in a hidden frame (clickjacking).",
        "fix": "Add: X-Frame-Options: DENY (or use CSP frame-ancestors).",
    },
    "X-Content-Type-Options": {
        "severity": "Low",
        "impact": "Browsers may guess the content type of a file, which can make a harmless file run as a script.",
        "fix": "Add: X-Content-Type-Options: nosniff",
    },
    "Referrer-Policy": {
        "severity": "Low",
        "impact": "Full page addresses may be shared with other sites.",
        "fix": "Add: Referrer-Policy: strict-origin-when-cross-origin",
    },
}


# ---------- small helpers ----------

def make_finding(issue, severity, evidence, impact, fix):
    return {
        "issue": issue,
        "severity": severity,
        "evidence": evidence,
        "impact": impact,
        "fix": fix,
    }


def severity_rank(finding):
    return SEVERITY_ORDER[finding["severity"]]


def fetch(url):
    try:
        response = requests.get(url, timeout=10)
        return response
    except requests.exceptions.RequestException as e:
        print("Could not reach the site:", e)
        return None


# ---------- header checks ----------

def check_security_headers(headers):
    findings = []
    csp = headers.get("Content-Security-Policy")
    for name, rule in HEADER_RULES.items():
        if name in headers:
            continue
        if name == "X-Frame-Options" and csp and "frame-ancestors" in csp.lower():
            continue
        findings.append(make_finding(
            "Missing " + name,
            rule["severity"],
            "The response did not contain a " + name + " header.",
            rule["impact"],
            rule["fix"],
        ))
    return findings


def check_hsts_quality(headers):
    value = headers.get("Strict-Transport-Security")
    if value is None:
        return []

    max_age = None
    for part in value.split(";"):
        part = part.strip().lower()
        if part.startswith("max-age="):
            number = part.split("=")[1].strip()
            if number.isdigit():
                max_age = int(number)

    if max_age is None:
        return [make_finding(
            "HSTS header has no valid max-age",
            "Low",
            "The header value was: " + value,
            "Browsers may ignore the policy.",
            "Use: Strict-Transport-Security: max-age=31536000; includeSubDomains",
        )]

    if max_age < ONE_YEAR:
        return [make_finding(
            "HSTS max-age is short",
            "Low",
            "max-age is " + str(max_age) + " seconds, less than one year (31536000).",
            "The browser forgets the HTTPS-only rule quickly, so protection is weak.",
            "Increase max-age to at least 31536000 once HTTPS works everywhere.",
        )]

    return []


# ---------- cookie checks ----------

def get_cookie_lines(response):
    try:
        return response.raw.headers.getlist("Set-Cookie")
    except AttributeError:
        return []


def check_cookies(cookie_lines):
    findings = []
    for line in cookie_lines:
        parts = line.split(";")
        name = parts[0].split("=")[0].strip()

        flags = []
        for p in parts[1:]:
            flags.append(p.strip().lower())

        has_secure = "secure" in flags
        has_httponly = "httponly" in flags
        has_samesite = False
        for f in flags:
            if f.startswith("samesite="):
                has_samesite = True

        is_session = False
        for hint in SESSION_HINTS:
            if hint in name.lower():
                is_session = True

        if is_session:
            important = "Medium"
        else:
            important = "Low"

        if not has_secure:
            findings.append(make_finding(
                "Cookie '" + name + "' has no Secure flag",
                important,
                "The Set-Cookie line for '" + name + "' did not include Secure.",
                "The cookie may be sent over plain HTTP, where it can be read.",
                "Add the Secure attribute to this cookie.",
            ))
        if not has_httponly:
            findings.append(make_finding(
                "Cookie '" + name + "' has no HttpOnly flag",
                important,
                "The Set-Cookie line for '" + name + "' did not include HttpOnly.",
                "If the site has an XSS bug, a script could read this cookie.",
                "Add the HttpOnly attribute to this cookie.",
            ))
        if not has_samesite:
            findings.append(make_finding(
                "Cookie '" + name + "' has no SameSite attribute",
                "Low",
                "The Set-Cookie line for '" + name + "' did not include SameSite.",
                "Other sites may be able to trigger requests that carry this cookie (CSRF).",
                "Add SameSite=Lax (or Strict) to this cookie.",
            ))
    return findings


# ---------- TLS checks ----------

def get_tls_details(hostname, port):
    context = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=10) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as tls:
            return tls.getpeercert(), tls.version()


def check_tls(url):
    parsed = urlparse(url)
    if parsed.scheme != "https":
        return [make_finding(
            "Site is served over HTTP",
            "Medium",
            "The final address was " + url,
            "Traffic between the visitor and the site is not encrypted.",
            "Serve the site over HTTPS and redirect HTTP to HTTPS.",
        )]
    hostname = parsed.hostname
    port = parsed.port or 443
    try:
        cert, version = get_tls_details(hostname, port)
    except ssl.SSLCertVerificationError as e:
        return [make_finding(
            "TLS certificate failed verification",
            "High",
            "Python could not verify the certificate: " + str(e.verify_message),
            "Browsers will show a warning, and visitors cannot be sure who they are talking to.",
            "Install a valid certificate from a trusted authority for this domain.",
        )]
    except OSError as e:
        return [make_finding(
            "Could not complete a TLS connection",
            "Medium",
            "The connection failed with: " + str(e),
            "Sentinel could not check the certificate.",
            "Check that the site accepts HTTPS connections on port " + str(port) + ".",
        )]

    expiry_seconds = ssl.cert_time_to_seconds(cert["notAfter"])
    days_left = int((expiry_seconds - time.time()) / 86400)

    issuer = {}
    for item in cert["issuer"]:
        for key, value in item:
            issuer[key] = value
    issuer_name = issuer.get("organizationName", "unknown")

    findings = []
    if days_left < 14:
        findings.append(make_finding(
            "Certificate expires very soon",
            "High",
            "The certificate expires in " + str(days_left) + " days.",
            "After expiry, browsers will block visitors with a warning.",
            "Renew the certificate now, and consider automatic renewal.",
        ))
    elif days_left < 30:
        findings.append(make_finding(
            "Certificate expires soon",
            "Medium",
            "The certificate expires in " + str(days_left) + " days.",
            "If it is not renewed, visitors will see a warning.",
            "Plan the renewal, and consider automatic renewal.",
        ))
    findings.append(make_finding(
        "TLS summary",
        "Info",
        "Protocol: " + version + ". Issuer: " + issuer_name + ". Expires in " + str(days_left) + " days.",
        "Information only.",
        "No action needed.",
    ))
    return findings


# ---------- HTTP to HTTPS redirect check ----------

def evaluate_redirect(final_url, status_code):
    if final_url.lower().startswith("https://"):
        return []
    return [make_finding(
        "HTTP does not redirect to HTTPS",
        "Medium",
        "The request to the http:// address ended on " + final_url + " (status " + str(status_code) + "), not on an https:// address.",
        "Visitors who type the plain http:// address stay on an unencrypted connection.",
        "Redirect all http:// requests to https:// (for example with a 301 redirect).",
    )]


def check_http_redirect(url):
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.port not in (None, 443):
        return []
    try:
        response = requests.get("http://" + parsed.hostname, timeout=10)
    except requests.exceptions.RequestException:
        return []
    return evaluate_redirect(response.url, response.status_code)


# ---------- report ----------

def generate_report(url, findings, filename):
    scan_time = datetime.now().strftime("%Y-%m-%d %H:%M")

    counts = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        counts[f["severity"]] += 1

    parts = []
    parts.append("<html><head><meta charset='utf-8'><title>Sentinel report</title>")
    parts.append("<style>body{font-family:sans-serif;max-width:800px;margin:30px auto;padding:0 15px}")
    parts.append(".finding{background:#f7f7f7;padding:10px 15px;margin:15px 0}</style></head><body>")
    parts.append("<h1>Sentinel security report</h1>")
    parts.append("<p><b>Target:</b> " + html.escape(url) + "<br>")
    parts.append("<b>Scanned:</b> " + scan_time + "</p>")
    parts.append("<h2>Summary</h2>")
    parts.append("<p>" + str(counts["High"]) + " High, " + str(counts["Medium"]) + " Medium, "
                 + str(counts["Low"]) + " Low, " + str(counts["Info"]) + " Info</p>")
    parts.append("<h2>Findings</h2>")

    if not findings:
        parts.append("<p>No findings.</p>")

    for f in findings:
        color = SEVERITY_COLORS[f["severity"]]
        parts.append("<div class='finding' style='border-left:6px solid " + color + "'>")
        parts.append("<h3>[" + html.escape(f["severity"]) + "] " + html.escape(f["issue"]) + "</h3>")
        parts.append("<p><b>Evidence:</b> " + html.escape(f["evidence"]) + "</p>")
        parts.append("<p><b>Impact:</b> " + html.escape(f["impact"]) + "</p>")
        parts.append("<p><b>Fix:</b> " + html.escape(f["fix"]) + "</p>")
        parts.append("</div>")

    parts.append("<h2>Method and limits</h2><ul>")
    parts.append("<li>Only one address was scanned, and only with read-only requests like a browser makes.</li>")
    parts.append("<li>A missing header is a weakness in configuration, not proof that the site can be attacked.</li>")
    parts.append("<li>Severity levels are Sentinel's own rules, not an official standard.</li>")
    parts.append("<li>This is not a full security audit.</li></ul></body></html>")

    with open(filename, "w", encoding="utf-8") as file:
        file.write("\n".join(parts))


def save_report(url, findings):
    hostname = urlparse(url).hostname
    filename = "report_" + hostname + ".html"
    generate_report(url, findings, filename)
    print()
    print("Report saved to", filename)


def print_findings(findings):
    if not findings:
        print("No findings.")
    for f in findings:
        print()
        print("[" + f["severity"] + "]", f["issue"])
        print("Evidence:", f["evidence"])
        print("Impact:", f["impact"])
        print("Fix:", f["fix"])


# ---------- running a scan ----------

def collect_findings(url):
    response = fetch(url)

    if response is None:
        if url.startswith("https://"):
            findings = check_tls(url)
            findings.sort(key=severity_rank)
            return url, findings, "Could not fetch the page. Only the TLS certificate was checked."
        return url, [], "Could not fetch the page."

    findings = []
    findings += check_security_headers(response.headers)
    findings += check_hsts_quality(response.headers)
    findings += check_cookies(get_cookie_lines(response))
    findings += check_tls(response.url)
    findings += check_http_redirect(response.url)
    findings.sort(key=severity_rank)
    return response.url, findings, None


def run_scan(url):
    final_url, findings, message = collect_findings(url)
    if message:
        print(message)
    print("Final URL:", final_url)
    print_findings(findings)
    if findings:
        save_report(final_url, findings)


# ---------- input ----------

def validate_url(raw):
    raw = raw.strip()
    if raw == "":
        return None, "The URL is empty."
    if " " in raw:
        return None, "The URL contains spaces."
    if "://" not in raw:
        raw = "https://" + raw

    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        return None, "Only http and https URLs are allowed."
    if not parsed.hostname:
        return None, "The URL has no website name."
    try:
        parsed.port
    except ValueError:
        return None, "The port number is not valid."
    return raw, None


def ask_permission(url):
    print("Target:", url)
    answer = input("Do you have permission to scan this site? (yes/no): ")
    return answer.strip().lower() == "yes"


def main():
    raw = input("Enter the website to scan: ")
    url, error = validate_url(raw)
    if error:
        print("Invalid URL:", error)
        return
    if not ask_permission(url):
        print("Scan cancelled. Only scan sites you have permission to test.")
        return
    run_scan(url)


if __name__ == "__main__":
    main()