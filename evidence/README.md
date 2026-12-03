# Evidence — Level 4, Parts 1–3

These are the attacks reproduced with plain HTTP (the same requests Burp
Repeater/Intruder would send), captured as request/response transcripts. Re-run
any of them to take your own Burp screenshots.

| Worksheet item | Where | Evidence |
|---|---|---|
| Step 3 — forged `alg:none` token accepted as admin | Meridian `:5001` | [part1_meridian.md](part1_meridian.md) |
| Step 4 — real vs made-up username differ (enumeration) | Meridian `:5001` | [part1_meridian.md](part1_meridian.md) |
| Step 5 — reset with a **computed** token `md5(user+"reset")[:8]` | Meridian `:5001` | [part1_meridian.md](part1_meridian.md) |
| Steps 6–14 — the 7 access-control attacks (one capture each) | vulnerable portal `:5002` | [part2_3_vulnerable.md](part2_3_vulnerable.md) |
| Steps 16–17 — the 2 CSRF attacks (forged grade + release link) | vulnerable portal `:5002` | [part2_3_vulnerable.md](part2_3_vulnerable.md) |
| Step 24 — each of the 9 attacks REFUSED on the fixed portal | fixed portal `:5003` | [step24_fixed.md](step24_fixed.md) |
| Step 24 — a grade request accepted **with** the token, refused without | fixed portal `:5003` | [step24_fixed.md](step24_fixed.md) |
| Steps 12/15/16/17/20/21/22 — written answers | — | [../NOTES.md](../NOTES.md) |
| N1–N4 hand-in (table, RBAC/ABAC, tests, `can()`) | — | [../NOTES.md](../NOTES.md), [../tests/test_extensions.py](../tests/test_extensions.py) |

## Screenshots (PNG, in `screenshots/`)

Request + response for each attack, captured live and rendered with headless
Chrome. Regenerate with `python attacks/make_screenshots.py`.

| File | Shows |
|---|---|
| `01_part1_forged_admin.png` | Step 3 — forged `alg:none` token → admin |
| `02_part1_enum_real.png` / `03_part1_enum_fake.png` | Step 4 — real (200) vs made-up (404) |
| `04_part1_computed_reset.png` | Step 5 — reset with a computed token |
| `06_attack6_hidden_console.png` | Attack 6 — registrar console (vertical) |
| `07_attack7_role_cookie.png` | Attack 7 — role cookie (403→200) |
| `08_attack8_method_bypass.png` | Attack 8 — GET releases grades |
| `09_attack9_idor.png` | Attack 9 — IDOR, private feedback leaked |
| `10_attack10_12_takeover.png` | Attacks 10–12 — dr_haddad takeover |
| `13_attack13_multistep.png` | Attack 13 — skip step 1 |
| `14_attack14_referer.png` | Attack 14 — forged Referer |
| `16_attack16_csrf_grade.png` | Attack 16 — CSRF grade (no token) |
| `17_attack17_csrf_link.png` | Attack 17 — CSRF release link |
| `20_fixed_attack6_refused.png` | Step 24 — attack 6 refused |
| `21_fixed_attack9_refused.png` | Step 24 — IDOR → 404 |
| `22_fixed_csrf_refused.png` | Step 24 — grade without token → 403 |
| `23_fixed_grade_with_token.png` | Step 24 — grade with token accepted |

## How to reproduce

```bash
# Meridian must be up on :5001 (your Docker app). Portals:
python run.py --reset && python run.py --port 5002        # (a pre-fix clone, for the attacks)
python run.py --port 5003                                  # the fixed copy

python attacks/part1_meridian.py
python attacks/part2_3_portal.py vuln  http://127.0.0.1:5002
python attacks/part2_3_portal.py fixed http://127.0.0.1:5003
```

The two CSRF attack pages are in [`../attacker/`](../attacker/): serve that
folder with `python -m http.server 8000 --bind 127.0.0.1`, sign in as dr_haddad,
and open `grade.html` (auto-submits) or click the link in `release.html`.

## Headline results

- **Part 1:** forged `alg:none` token → `{"user":"admin","is_staff":true}` from
  `/api/whoami/` with no key. `/auth/forgot/` returns 200 for real users and 404
  for made-up ones. Reset token is `md5(username+"reset")[:8]` (matched for both
  `jdoe` and `admin`); jdoe's password was reset with the computed token and
  restored afterwards.
- **Part 2:** all seven attacks succeeded — lina made herself `instructor`, read
  a cookie into the gradebook, released grades via GET, read another student's
  private feedback, **took over dr_haddad's account** (logged in as user id 2),
  changed her own grade by skipping step 1, and added herself as a TA with a
  forged `Referer`.
- **Part 3:** the cross-site auto-POST set a grade and the single link released
  the grades, both with only the session cookie.
- **Step 24 (fixed):** every one of the nine is refused (401/403/404/405), while
  lina can still read her own submission and course materials, and dr_haddad can
  grade **only** when the request carries the CSRF token.
