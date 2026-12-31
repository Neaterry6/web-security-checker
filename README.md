# 🛡️ Web Security Checker

[![CI](https://github.com/Neaterry6/web-security-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/Neaterry6/web-security-checker/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

Grade your own site's security posture in one command — no dependencies, no account, and no data sent anywhere except DNS-over-HTTPS lookups for your domain's public records.

Part of a small web & security testing suite by [Neaterry6](https://github.com/Neaterry6):
[site-crawl-auditor](https://github.com/Neaterry6/site-crawl-auditor) ·
[authorized-pentest-toolkit](https://github.com/Neaterry6/authorized-pentest-toolkit)

## ✨ What it checks

- **Security headers** with an A–F grade: HSTS, CSP (including the `unsafe-inline` warning), X-Content-Type-Options, clickjacking protection, Referrer-Policy, Permissions-Policy, COOP/CORP, and version-disclosure headers — every failure comes with the exact fix to apply
- **TLS**: protocol version, cipher, issuer, and a certificate expiry countdown
- **DNS / email authentication**: A/AAAA/MX/CAA records, SPF, and DMARC policy strength
- **Cookies**: `Secure` / `HttpOnly` / `SameSite` flags

## 📦 Install

Requires Python 3.10+. No third-party dependencies.

```bash
git clone https://github.com/Neaterry6/web-security-checker
cd web-security-checker
pip install -e .
```

## 🚀 Usage

```bash
# Full check
web-security-checker https://your-site.example

# Machine-readable output + CI gate: fail the build below grade B
web-security-checker https://your-site.example --json --min-grade B

# Skip DNS lookups (offline / localhost)
web-security-checker http://localhost:3000 --no-dns
```

| Option | Default | Description |
|---|---|---|
| `--json` | off | Print the full report as JSON |
| `--no-dns` | off | Skip DNS / email-authentication checks |
| `--min-grade` | `C` | Exit non-zero if the header grade is below this (`A`/`B`/`C`/`D`/`F`) |

## 🖥️ Example output

Real run against a bare local demo server (no security headers at all — hence the F):

```text
$ web-security-checker http://127.0.0.1:8791 --no-dns

Web Security Checker — http://127.0.0.1:8791 (HTTP 200)
Header grade: F (0/100)

  ✗ HSTS: Add Strict-Transport-Security: max-age=31536000; includeSubDomains
  ✗ Content-Security-Policy: Add a Content-Security-Policy that restricts script/style sources
  ✗ X-Content-Type-Options: Add X-Content-Type-Options: nosniff
  ✗ Clickjacking protection: Add X-Frame-Options: DENY/SAMEORIGIN or CSP frame-ancestors
  ✗ Referrer-Policy: Add Referrer-Policy: strict-origin-when-cross-origin
  ✗ Permissions-Policy: Add a Permissions-Policy disabling unused browser features
  ✗ Cross-Origin-Opener-Policy: Consider Cross-Origin-Opener-Policy: same-origin
  ✗ Cross-Origin-Resource-Policy: Consider Cross-Origin-Resource-Policy: same-site
  ! Version disclosure: Headers reveal stack details: server
  ✗ TLS: Site is not served over HTTPS
```

Apply the suggested headers, re-run, and watch the grade climb.

## ⚖️ Responsible use

Built for checking sites you own or administer. It only reads public response headers, the public TLS certificate, and public DNS records — it does not probe, fuzz, or attempt to bypass anything. See [SECURITY.md](SECURITY.md).

## 🛠️ Development

```bash
python -m unittest discover -s tests -v
```

## 📄 License

MIT © Akewushola Abdulbakri Temitope ([Neaterry6](https://github.com/Neaterry6)) — see [LICENSE](LICENSE).
