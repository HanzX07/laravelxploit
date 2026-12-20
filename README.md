# LaraXploit

Mass exploiter for Laravel-based applications. Chains four vectors per target:
LFM misconfiguration discovery → HX07 shell drop, UniSharp LFM trailing-dot
RCE, `.env` leak harvest with automatic Livewire escalation, and CVE-2025-54068
signed-snapshot RCE.

> **Authorized use only.** Run against systems you own or have written
> permission to test. The author is not responsible for unauthorized use.

---

## Table of Contents

- [Vectors](#vectors)
- [Installation](#installation)
- [Usage](#usage)
- [Attack Chains](#attack-chains)
  - [Vector 1: acl=false HX07 loader drop](#vector-1-aclfalse-hx07-loader-drop)
  - [Vector 2: CVE-2024-21546 UniSharp LFM trailing-dot RCE](#vector-2-cve-2024-21546-unisharp-lfm-trailing-dot-rce)
  - [Vector 3: .env leak harvest](#vector-3-env-leak-harvest)
  - [Vector 4: CVE-2025-54068 Livewire v3 hydration RCE](#vector-4-cve-2025-54068-livewire-v3-hydration-rce)
- [Output Files](#output-files)
- [Concurrency](#concurrency)
- [Requirements](#requirements)
- [Limitations](#limitations)
- [Credits](#credits)
- [License](#license)

---

## Vectors

| # | Vector | Class | Requires | Reliability |
|---|--------|-------|----------|-------------|
| 1 | `acl=false` → HX07 loader drop | Shell placement | LFM `/initialize` returns `acl:false` | Depends on upload filter |
| 2 | CVE-2024-21546 | RCE | UniSharp LFM route reachable without auth | Not guaranteed |
| 3 | `.env` leak harvest | Recon | `.env*` web-accessible | Depends on deployment |
| 4 | CVE-2025-54068 | RCE | Livewire v3 ≤ 3.6.3 + `APP_KEY` | Highest of the four |

Vector 3 feeds vector 4 automatically: a leaked `APP_KEY` is used to HMAC-sign
a malicious Livewire snapshot and POST it to `/livewire/update`.

Vector 1 is a placement step, not RCE. It drops a loader that fetches HX07 from
a remote URL and evals it. After the drop, you log in to HX07 with the bcrypt
password matching the hash in the shell source.

---

## Installation

```bash
git clone https://github.com/<you>/laraxploit
cd laraxploit
pip install -r requirements.txt
