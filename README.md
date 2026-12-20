# LaraXploit

Mass exploiter for Laravel-based applications. Chains four vectors per target:
LFM misconfiguration discovery → HX07 shell drop, UniSharp LFM trailing-dot
RCE, `.env` leak harvest with automatic Livewire escalation, and CVE-2025-54068
signed-snapshot RCE.

> **Authorized use only.** Run against systems you own or have written
> permission to test. The author is not responsible for unauthorized use.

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

Password Shell : hanz

---

## Harvest list for the operator:

`shells.txt` — clean list for a shell checker. Feed to your HX07 login flow.

`uploads_deployed.txt` — full audit trail. Includes UPLOADED (login gate,
not confirmed) and `UNVERIFIED`. Use to re-probe manually.

`rce_confirmed.txt` — CVE-2024-21546 command output already captured.

`livewire_rce.txt` — CVE-2025-54068 command output already captured.

`LeakENV.txt` — raw .env dumps. Contains DB credentials, mail config,
sometimes AWS keys, Stripe secrets, etc. Treat as sensitive.

`weak_sites.txt` — acl=false endpoints, for reprocessing with different
payloads.

---

## Installation

```bash
git clone https://github.com/HanzX07/laravelxploit
cd laraxploit
pip3 install -r requirements.txt
python3 hx.py```

---

## License

MIT — see [LICENSE](LICENSE).
