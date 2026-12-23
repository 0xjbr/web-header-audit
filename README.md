# Web Header Audit

[![Tests](https://github.com/0xjbr/web-header-audit/actions/workflows/tests.yml/badge.svg)](https://github.com/0xjbr/web-header-audit/actions/workflows/tests.yml)

Grades a website's security headers, cookies and TLS certificate from the command line. One Python file, no required packages.

فاحص سريع لإعدادات أمان المواقع من سطر الأوامر، يعطي تقييم من A إلى F مع سبب كل ملاحظة.

```
$ python header_audit.py github.com

https://github.com  (HTTP 200)
Grade A  92/100

  PASS  HTTPS                      The final page is served over HTTPS
  PASS  TLS certificate            Valid for 35 more days, TLSv1.3
  PASS  Strict-Transport-Security  max-age is 365 days
  PASS  Content-Security-Policy    Scripts are restricted
  ...
  WARN  Cookies                    _octo lacks HttpOnly
```

## Use

Needs Python 3.10 or later.

```
python header_audit.py example.com another.example
python header_audit.py --fix example.com             # shows how to fix each problem
python header_audit.py --json example.com
python header_audit.py --min-score 80 example.com    # exits with 1 below 80, for CI
```

Exit codes: 0 fine, 1 below `--min-score`, 2 a site could not be checked.

If Python on Windows rejects a certificate that browsers accept, run `pip install certifi`. The tool uses it when it is there.

## What it checks

HTTPS, certificate validity, HSTS, Content-Security-Policy, clickjacking protection, `nosniff`, Referrer-Policy, Permissions-Policy, cookie flags, and software versions in headers.

## Limits

It makes one normal page request per site (plus redirects) and a TLS connection. It reads the first page's headers only, so a good grade does not mean that a site is secure. The weights behind the score are my own judgment, not a standard.

## Tests

```
python -m unittest
```

---

Programmed by Saud Aljabri · © 2026
