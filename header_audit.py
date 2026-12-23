"""Audit a website's security headers, cookies and TLS certificate.

Makes one ordinary GET request (plus redirects) and only reads the reply.
Standard library only.
"""

from __future__ import annotations

import argparse
import json
import re
import socket
import ssl
import sys
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit

PASS, WARN, FAIL = "pass", "warn", "fail"
POINTS = {PASS: 1.0, WARN: 0.5, FAIL: 0.0}
MIN_HSTS = 15_552_000  # 180 days

# Safe starting points. A Content-Security-Policy must be fitted to each site.
FIXES = {
    "HTTPS": "Redirect every http:// address to https://",
    "TLS certificate": "Renew the certificate and automate renewal",
    "Strict-Transport-Security": "Strict-Transport-Security: max-age=31536000",
    "Content-Security-Policy": "Content-Security-Policy-Report-Only: default-src 'self'  (enforce it once reports are clean)",
    "Clickjacking protection": "Content-Security-Policy: frame-ancestors 'self'",
    "X-Content-Type-Options": "X-Content-Type-Options: nosniff",
    "Referrer-Policy": "Referrer-Policy: strict-origin-when-cross-origin",
    "Permissions-Policy": "Permissions-Policy: camera=(), microphone=(), geolocation=()",
    "Cookies": "Add Secure, HttpOnly and SameSite=Lax to cookies that scripts do not read",
    "Version disclosure": "Turn off version numbers in the server's settings",
}


@dataclass
class Finding:
    check: str
    status: str
    detail: str
    weight: int


def parse_csp(value: str) -> dict[str, list[str]]:
    policy: dict[str, list[str]] = {}
    for part in value.split(";"):
        words = part.split()
        if words:
            policy.setdefault(words[0].lower(), [w.lower() for w in words[1:]])
    return policy


def check_https(final_url: str) -> Finding:
    if urlsplit(final_url).scheme == "https":
        return Finding("HTTPS", PASS, "The final page is served over HTTPS", 3)
    return Finding("HTTPS", FAIL, "The final page is served over plain HTTP", 3)


def check_hsts(headers, https: bool) -> Finding:
    name, value = "Strict-Transport-Security", headers.get("Strict-Transport-Security")
    if not https:
        return Finding(name, FAIL, "Has no effect without HTTPS", 2)
    if not value:
        return Finding(name, FAIL, "Missing: a visitor's first request can be downgraded to HTTP", 2)
    match = re.search(r'max-age\s*=\s*"?(\d+)', value, re.I)
    age = int(match.group(1)) if match else 0
    if age == 0:
        return Finding(name, FAIL, "max-age is missing or 0, which turns HSTS off", 2)
    if age < MIN_HSTS:
        return Finding(name, WARN, f"max-age is {age // 86400} days; use at least 180", 2)
    return Finding(name, PASS, f"max-age is {age // 86400} days", 2)


def check_csp(headers) -> Finding:
    name, values = "Content-Security-Policy", headers.get_all("Content-Security-Policy") or []
    if not values:
        if headers.get("Content-Security-Policy-Report-Only"):
            return Finding(name, WARN, "Report-only: violations are logged, not blocked", 3)
        return Finding(name, FAIL, "Missing: nothing limits injected scripts", 3)
    # Several policies apply together, so a script is held back if any one of them is strict.
    problems = [csp_problems(parse_csp(value)) for value in values]
    weakest = min(problems, key=len)
    if weakest:
        return Finding(name, WARN, "Weak: " + ", ".join(weakest), 3)
    return Finding(name, PASS, "Scripts are restricted", 3)


def csp_problems(policy: dict[str, list[str]]) -> list[str]:
    scripts = policy.get("script-src", policy.get("default-src"))
    if scripts is None:
        return ["no script-src or default-src"]
    problems = []
    trusted = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in scripts)
    if "'unsafe-inline'" in scripts and not trusted:
        problems.append("'unsafe-inline' scripts allowed")
    if "'unsafe-eval'" in scripts:
        problems.append("'unsafe-eval' allowed")
    if "'strict-dynamic'" not in scripts and {"*", "http:", "https:", "data:"} & set(scripts):
        problems.append("scripts allowed from any site")
    return problems


def check_framing(headers) -> Finding:
    name = "Clickjacking protection"
    for value in headers.get_all("Content-Security-Policy") or []:
        ancestors = parse_csp(value).get("frame-ancestors")
        if ancestors is not None and not {"*", "http:", "https:"} & set(ancestors):
            return Finding(name, PASS, "frame-ancestors limits who can embed the page", 2)
    value = (headers.get("X-Frame-Options") or "").strip().upper()
    if value in ("DENY", "SAMEORIGIN"):
        return Finding(name, PASS, f"X-Frame-Options: {value}", 2)
    if value:
        return Finding(name, FAIL, f"Browsers ignore X-Frame-Options: {value[:40]}", 2)
    return Finding(name, FAIL, "Any site can embed this page in a frame", 2)


def check_nosniff(headers) -> Finding:
    if (headers.get("X-Content-Type-Options") or "").strip().lower() == "nosniff":
        return Finding("X-Content-Type-Options", PASS, "nosniff", 1)
    return Finding("X-Content-Type-Options", FAIL, "nosniff is missing", 1)


def check_referrer(headers) -> Finding:
    name, value = "Referrer-Policy", headers.get("Referrer-Policy")
    if not value:
        return Finding(name, WARN, "Missing: the browser's default applies", 1)
    policy = value.split(",")[-1].strip().lower()
    if policy in ("unsafe-url", "no-referrer-when-downgrade"):
        return Finding(name, FAIL, f"{policy} sends full URLs to other sites", 1)
    return Finding(name, PASS, policy, 1)


def check_permissions(headers) -> Finding:
    if headers.get("Permissions-Policy"):
        return Finding("Permissions-Policy", PASS, "Set", 1)
    return Finding("Permissions-Policy", WARN, "Missing: camera, location and others are not restricted", 1)


def check_cookies(headers, https: bool) -> Finding:
    cookies = headers.get_all("Set-Cookie") or []
    if not cookies:
        return Finding("Cookies", PASS, "None set on this page", 2)
    problems = []
    for cookie in cookies:
        first, *attributes = cookie.split(";")
        flags = {a.split("=")[0].strip().lower() for a in attributes}
        missing = [n for n in ("Secure", "HttpOnly", "SameSite") if n.lower() not in flags]
        if missing:
            problems.append((first.split("=")[0].strip(), missing))
    if not problems:
        return Finding("Cookies", PASS, f"{len(cookies)} set, all with Secure, HttpOnly and SameSite", 2)
    detail = "; ".join(f"{name} lacks {', '.join(missing)}" for name, missing in problems[:4])
    insecure = https and any("Secure" in missing for _, missing in problems)
    return Finding("Cookies", FAIL if insecure else WARN, detail, 2)


def check_disclosure(headers) -> Finding:
    leaks = [
        f"{name}: {headers[name]}"
        for name in ("Server", "X-Powered-By", "X-AspNet-Version")
        if headers.get(name) and re.search(r"\d", headers[name])
    ]
    if leaks:
        return Finding("Version disclosure", WARN, "; ".join(leaks)[:120], 1)
    return Finding("Version disclosure", PASS, "No software versions in headers", 1)


def check_certificate(host: str, port: int, timeout: float) -> Finding:
    name = "TLS certificate"
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with tls_context().wrap_socket(raw, server_hostname=host) as tls:
                version, expires = tls.version(), tls.getpeercert()["notAfter"]
    except OSError as error:
        return Finding(name, FAIL, f"Could not verify: {error}", 2)
    end = datetime.fromtimestamp(ssl.cert_time_to_seconds(expires), timezone.utc)
    days = (end - datetime.now(timezone.utc)).days
    status = PASS if days >= 14 else WARN
    return Finding(name, status, f"Valid for {days} more days, {version}", 2)


def grade(findings: list[Finding]) -> tuple[int, str]:
    total = sum(f.weight for f in findings)
    score = round(100 * sum(POINTS[f.status] * f.weight for f in findings) / total)
    letter = next(letter for limit, letter in ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F")) if score >= limit)
    return score, letter


def tls_context() -> ssl.SSLContext:
    """System trust store, plus certifi's if installed (Windows may lack some roots)."""
    context = ssl.create_default_context()
    try:
        import certifi
    except ImportError:
        return context
    context.load_verify_locations(certifi.where())
    return context


def fetch(url: str, timeout: float):
    request = urllib.request.Request(url, headers={"User-Agent": "web-header-audit/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=tls_context()) as response:
            return response.status, response.url, response.headers
    except urllib.error.HTTPError as error:  # an error page has headers worth checking too
        with error:
            return error.code, error.url, error.headers


def audit(url: str, timeout: float = 10) -> dict:
    if "://" not in url:
        url = "https://" + url
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"not a web address: {url}")
    status, final_url, headers = fetch(url, timeout)
    final = urlsplit(final_url)
    https = final.scheme == "https"
    findings = [check_https(final_url)]
    if https:
        findings.append(check_certificate(final.hostname, final.port or 443, timeout))
    findings += [
        check_hsts(headers, https),
        check_csp(headers),
        check_framing(headers),
        check_nosniff(headers),
        check_referrer(headers),
        check_permissions(headers),
        check_cookies(headers, https),
        check_disclosure(headers),
    ]
    score, letter = grade(findings)
    return {
        "url": url,
        "final_url": final_url,
        "http_status": status,
        "score": score,
        "grade": letter,
        "findings": [asdict(f) for f in findings],
    }


def show(report: dict, color: bool, fixes: bool = False) -> None:
    paint = {PASS: "\033[92m", WARN: "\033[93m", FAIL: "\033[91m"} if color else dict.fromkeys(POINTS, "")
    reset = "\033[0m" if color else ""
    print(f"\n{report['final_url']}  (HTTP {report['http_status']})")
    print(f"Grade {report['grade']}  {report['score']}/100\n")
    for f in report["findings"]:
        detail = "".join(c if c.isprintable() else "?" for c in f["detail"])
        print(f"  {paint[f['status']]}{f['status'].upper():4}{reset}  {f['check']:26} {detail}")
        if fixes and f["status"] != PASS:
            print(f"        fix: {FIXES[f['check']]}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit a website's security headers, cookies and TLS certificate.")
    parser.add_argument("urls", nargs="+", metavar="URL")
    parser.add_argument("--json", action="store_true", help="print the reports as JSON")
    parser.add_argument("--fix", action="store_true", help="show how to fix each problem")
    parser.add_argument("--min-score", type=int, default=0, metavar="N", help="exit with 1 if any score is below N")
    parser.add_argument("--timeout", type=float, default=10, metavar="SECONDS")
    args = parser.parse_args(argv)

    reports, failed = [], False
    for url in args.urls:
        try:
            reports.append(audit(url, args.timeout))
        except (OSError, ValueError) as error:
            print(f"{url}: {error}", file=sys.stderr)
            failed = True
    if args.json:
        print(json.dumps(reports, indent=2))
    else:
        for report in reports:
            show(report, sys.stdout.isatty(), args.fix)
    if failed:
        return 2
    return int(any(r["score"] < args.min_score for r in reports))


if __name__ == "__main__":
    sys.exit(main())
