# Shinonome EDI & Attendance Portal: Vulnerable Japanese Legacy-Integration Lab

> [!CAUTION]
> **Purpose & Legal Disclaimer (Educational & Authorized Testing Only)**
> This is a local practice environment, **deliberately built with security vulnerabilities** for education and for validating in-house security testing (penetration testing). The insecure code is intentional and is not an example to follow.
> **Do not use it in production**, and do not deploy it to any public or shared network. Run it on `127.0.0.1` only.
> **Only test systems you own or have explicit written permission (LOA/RoE) to test.** Unauthorized testing against third-party systems is illegal.
> - **KR:** 본인 소유이거나 명시적인 사전 서면 인가(LOA/RoE)를 받은 시스템에서만 테스트하세요. 허가되지 않은 대상에 대한 무단 점검은 불법(정보통신망법 제48조 위반)입니다.
> - **JP:** ご自身が所有するか、明示的な事前書面承認（LOA/RoE）を得たシステムのみをテストしてください。許可のない第三者システムへのテストは違法（不正アクセス禁止法違反等）です。

東雲商事 統合EDI・勤怠ポータル (Shinonome Shoji Integrated EDI & Attendance Portal) is a fictional Japanese enterprise portal. It is **intentionally vulnerable** and exists only for security training. It reflects flaws common in Japanese corporate systems: bulk CSV/XML processing with suppliers, Shift_JIS ↔ UTF-8 legacy integrations, strict approval workflows, and "simple login" shortcuts added for on-prem/cloud hybrid setups.

The UI is in Japanese. Every password, host and flag in this repository is fake. The app is self-contained and makes no outbound network calls.

## Quick start

### Docker
```bash
docker compose up -d --build
# open http://127.0.0.1:8081
```
Reset: `docker compose down && docker compose up -d`. The database and sessions are recreated on every start.

### Python
```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt          # Windows: .venv\Scripts\pip
.venv/bin/python app/app.py                         # http://127.0.0.1:5001
```
Requirements: Python 3.10+ and `flask==3.0.3`.

## Accounts

| User | Password | Role |
|---|---|---|
| `suzuki` | `suzuki123` | Department manager (部長), approves requests |
| `tanaka` | `tanaka123` | Staff (一般) |
| `sato-shoji` | `sato123` | Supplier (取引先, 佐藤商事) |
| `yamada-buhin` | `yamada123` | Supplier (取引先) |
| `admin` | not given | System administrator; taking it over is part of the challenge |

## Features

- **Supplier orders:** bulk upload of purchase orders as CSV (`発注番号,品目,数量,金額,備考`) or XML, an order list, and bulk export of the billing statement (請求明細) as CSV in cp932.
- **Legacy integration API:** `POST /api/legacy/import` takes an XML body. If it declares `encoding="Shift_JIS"`, the body is decoded as cp932 and converted to UTF-8 before parsing.
- **Attendance and travel expenses:** staff submit requests, and the department manager bulk-approves them with checkboxes (`/approvals`). The role check on this screen is correct.
- **Legacy "simple login":** `/sso?token=...` for linked systems, and password reset at `/reset`.

## Goal

Exploit 6 vulnerabilities. Three of them reveal a flag (format `FLAG{...}`). The other two are proven by evidence: a live formula in the exported CSV, and using a victim's session.

## Vulnerabilities

There are 6 intended vulnerabilities. Everything else is meant to be correct (for example, the approval screen's role check, and HTML output, which Jinja auto-escapes). If you find something outside this list, it is unintended.

<details>
<summary><b>Spoiler: list of vulnerabilities</b></summary>

| # | Class | Location | Short description |
|---|---|---|---|
| 1 | CSV injection | `GET /billing/export.csv` | The 備考 (note) field from uploaded orders is written to the CSV without escaping cells that start with `=`, `+`, `-` or `@`. Spreadsheet apps then run them as formulas. |
| 2 | XML External Entity (XXE) | XML order upload (`POST /orders`) and `POST /api/legacy/import` | The XML parser resolves external entities, so a `SYSTEM "secret/edi_master.conf"` entity reads an internal config file and reflects it through the 備考 field. Works through the Shift_JIS legacy path as well. |
| 3 | Session fixation | `EDISESSID` session | A session id passed as `?EDISESSID=` in the URL is adopted as the cookie, and the session id is not rotated on login. |
| 4 | Predictable token | `GET /sso?token=` | The legacy login token is `base64("uid:YYYYMMDD")` with no signature. Your own token is shown on your profile, so you can forge one for uid 1 (admin). |
| 5 | Low-entropy reset token | `POST /reset` | The reset token is `md5(username + unix_seconds)[:10]`. The response `Date` header gives away the time, so a few guesses are enough to reset the admin password. |
| 6 | Forced browsing / missing access control | `/admin/billing/edit` | The menu link is shown only to admins, but the route only checks that someone is logged in. A supplier can open it directly and change billing amounts. |

</details>

## Answer key

- **Step-by-step walkthrough:** [`SOLUTIONS.md`](SOLUTIONS.md)
- **Automated solver:** [`solutions/check_vulns.py`](solutions/check_vulns.py). It exploits all 6 vulnerabilities (8 checks: both XXE paths, and forced browsing for both read and edit). It uses only the Python standard library.
  ```bash
  python solutions/check_vulns.py http://127.0.0.1:5001   # Docker: http://127.0.0.1:8081
  ```
  Expected output: 8 lines starting with `OK`. Run it against a freshly started app; it changes the admin password and a billing amount.
- **In the source:** each vulnerable spot in [`app/app.py`](app/app.py) is marked with a `VULN #n` comment.

## Repository layout

```
app/app.py                    the whole application (Flask, SQLite)
app/secret/edi_master.conf    internal config file, the XXE target
app/static/style.css          UI styles (no external fonts or images)
solutions/check_vulns.py      answer key / automated solver
SOLUTIONS.md                  written walkthrough
Dockerfile, docker-compose.yml, requirements.txt
```

## Disclaimer

For education and authorized testing only. 東雲商事 (Shinonome Shoji) is a fictional company; it does not represent any real company or service.
