import requests
import re
from urllib.parse import urlparse

TIMEOUT = 10
HEADERS = {"User-Agent": "SecureScan/1.0 (Educational Scanner)"}

SECURITY_HEADERS = [
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-XSS-Protection",
    "Referrer-Policy",
    "Permissions-Policy",
]

ADMIN_PATHS = ["/admin", "/admin/login", "/wp-admin", "/administrator", "/cpanel", "/dashboard"]

SQL_ERROR_PATTERNS = [
    r"sql syntax.*mysql", r"warning.*mysql_", r"unclosed quotation mark",
    r"pg_query\(\)", r"ORA-\d{5}", r"microsoft ole db provider for sql server",
]

XSS_TEST_PAYLOAD = "<script>alert(1)</script>"


def fetch(url, params=None):
    try:
        r = requests.get(url, headers=HEADERS, timeout=TIMEOUT, params=params,
                         allow_redirects=True, verify=False)
        return r
    except requests.RequestException:
        return None


def check_https(url):
    parsed = urlparse(url)
    if parsed.scheme == "http":
        return {
            "check": "Insecure Communication (HTTP)",
            "severity": "High",
            "description": "The website is using HTTP instead of HTTPS. Data sent over HTTP is not encrypted.",
        }
    return None


def check_security_headers(response):
    findings = []
    for header in SECURITY_HEADERS:
        if header not in response.headers:
            findings.append({
                "check": f"Missing Header: {header}",
                "severity": "Medium",
                "description": f"The security header '{header}' is not set. This can expose the site to various attacks.",
            })
    return findings


def check_server_info(response):
    server = response.headers.get("Server", "")
    powered_by = response.headers.get("X-Powered-By", "")

    findings = []
    if server:
        findings.append({
            "check": "Server Information Exposed",
            "severity": "Low",
            "description": f"Server header reveals: '{server}'. Hiding server info reduces attacker reconnaissance.",
        })
    if powered_by:
        findings.append({
            "check": "Technology Stack Exposed",
            "severity": "Low",
            "description": f"X-Powered-By header reveals: '{powered_by}'. This leaks backend technology.",
        })
    return findings


def check_cookies(response):
    findings = []
    for cookie in response.cookies:
        issues = []
        if not cookie.secure:
            issues.append("missing Secure flag")
        if not cookie.has_nonstandard_attr("HttpOnly"):
            issues.append("missing HttpOnly flag")
        if issues:
            findings.append({
                "check": f"Insecure Cookie: {cookie.name}",
                "severity": "Medium",
                "description": f"Cookie '{cookie.name}' has: {', '.join(issues)}. This can allow session hijacking.",
            })
    return findings


def check_admin_panels(base_url):
    findings = []
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    for path in ADMIN_PATHS:
        r = fetch(origin + path)
        if r and r.status_code in (200, 302, 301):
            findings.append({
                "check": f"Admin Panel Exposed: {path}",
                "severity": "High",
                "description": f"An admin panel was found at '{origin + path}'. Exposed admin areas are a major security risk.",
            })
    return findings


def check_directory_listing(response):
    indicators = ["Index of /", "Directory listing for", "Parent Directory"]
    content = response.text
    for indicator in indicators:
        if indicator in content:
            return {
                "check": "Directory Listing Enabled",
                "severity": "Medium",
                "description": "The server is showing directory contents. This can expose sensitive files to attackers.",
            }
    return None


def check_sql_errors(url):
    # append a single quote to trigger SQL errors
    test_url = url.rstrip("/") + "/?id=1'"
    r = fetch(test_url)
    if not r:
        return None

    content = r.text.lower()
    for pattern in SQL_ERROR_PATTERNS:
        if re.search(pattern, content, re.IGNORECASE):
            return {
                "check": "Possible SQL Injection Error Detected",
                "severity": "Critical",
                "description": "The server returned a SQL error message. This may indicate vulnerability to SQL injection attacks.",
            }
    return None


def check_xss_reflection(url):
    r = fetch(url, params={"q": XSS_TEST_PAYLOAD})
    if r and XSS_TEST_PAYLOAD in r.text:
        return {
            "check": "Possible XSS Reflection",
            "severity": "High",
            "description": "A test XSS payload was reflected in the page response. The site may be vulnerable to cross-site scripting.",
        }
    return None


def run_scan(url):
    results = {
        "url": url,
        "findings": [],
        "summary": {},
        "error": None,
    }

    r = fetch(url)
    if not r:
        results["error"] = "Could not connect to the target website. Please check the URL and your internet connection."
        return results

    # run all checks
    checks = []

    https_issue = check_https(url)
    if https_issue:
        checks.append(https_issue)

    checks.extend(check_security_headers(r))
    checks.extend(check_server_info(r))
    checks.extend(check_cookies(r))
    checks.extend(check_admin_panels(url))

    dir_issue = check_directory_listing(r)
    if dir_issue:
        checks.append(dir_issue)

    sql_issue = check_sql_errors(url)
    if sql_issue:
        checks.append(sql_issue)

    xss_issue = check_xss_reflection(url)
    if xss_issue:
        checks.append(xss_issue)

    results["findings"] = checks

    # tally severity counts
    severity_order = ["Critical", "High", "Medium", "Low"]
    summary = {s: 0 for s in severity_order}
    for finding in checks:
        sev = finding.get("severity")
        if sev in summary:
            summary[sev] += 1

    results["summary"] = summary
    results["total"] = len(checks)

    return results
