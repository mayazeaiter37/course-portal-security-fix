# Level 4 — Part 4 write-up (Course Portal fix)

The whole access-control model lives in [`portal/policy.py`](portal/policy.py).
Every route declares the permission it needs; one `before_request` hook enforces
RBAC → CSRF → object load → ABAC for every request. Run `python -m pytest -q`:
**53 passed** (the 25 that described the fix now pass, the 16 that passed from
the start still pass, plus 12 new tests for N1–N4).

## The policy table (step 18)

| Permission | Roles (RBAC) | Condition (ABAC) | Rule |
|---|---|---|---|
| `view_material` | student, TA, instructor | course in `enrolled_in` or `staff_of` | R1 |
| `submit` | student | course in `enrolled_in`, before deadline (+N2) | R2 |
| `view_grade` | student | own submission **and** released | R3 |
| `create_assignment` | instructor | course in `teaches` | R4 |
| `grade` | TA, instructor | course in `staff_of`, not released (+N4) | R5 |
| `change_grade` | instructor | course in `teaches`, before grade deadline (+N3) | R5 |
| `enroll` | registrar | none | R6 |
| `view_gradebook` | TA, instructor, **chair** | TA/instr: course in `staff_of`; chair: same dept (N1) | attack 2 |
| `release_grades` | instructor | course in `teaches` | attack 3 |
| `manage_roles` | registrar | none | attack 1 |
| `assign_staff` | registrar | none | attack 7 |

`can(user, perm, obj, ctx)` does step 1 (role holds the permission) then step 2
(the condition). An undefined permission, or a user whose role lacks it, is
denied. `ctx["network"]` is `"campus"`/`"external"`; `ctx["now"]` is the server
clock.

## Removing what a policy cannot fix (step 21)

- **Attack 1** — only a *secret path* (`/registrar-x9k2`) kept lina out, and
  `robots.txt` leaked it. Now the route needs `manage_roles`; knowing the path
  changes nothing.
- **Attack 2** — the gradebook read the role from a client **cookie**. Now the
  server reads the role from the database via `view_gradebook`; the cookie is
  gone (`auth.py` no longer sets it).
- **Attack 3 / 8** — `GET /staff/release/<id>` changed data. Release is now
  **POST only**, so a GET (or a plain link) cannot release.
- **Attack 4** — `/submissions/<id>` only checked "signed in". Now it needs
  `view_grade` on *that* submission, and a non-owned record answers **404, not
  403** so its existence stays hidden.
- **Attack 5** — `PUT /api/users/<id>/email` let the client pick the target.
  The server now changes only `current_user`'s own e-mail, and rejects an
  address already taken by someone else.
- **Attack 6** — step 2 (`/change/confirm`) *assumed* step 1 had authorised it.
  It now carries `change_grade` itself.
- **Attack 7** — the TA-add trusted the `Referer`, a client-written header. It
  now needs `assign_staff` (registrar); a forged `Referer` is ignored.

## CSRF (step 22)

- **Create:** `new_csrf_token()` stores `secrets.token_urlsafe(32)` in
  `session["csrf_token"]` at login, so a pre-login token is replaced.
- **Embed:** every state-changing form has a hidden `csrf_token`; `base.html`
  carries `<meta name="csrf-token">` for scripts.
- **Check:** the hook rejects every unsafe request (POST/PUT/PATCH/DELETE) whose
  `csrf_token` field or `X-CSRF-Token` header does not match the session token,
  compared with `hmac.compare_digest`. It sits in the hook so no route skips it.
- **Cookie (`create_app`):** `HttpOnly` and `SameSite=Lax` work on plain
  `http://`. `Secure` needs **HTTPS** and is left off for the lab.

## Short answers to the question steps

- **12:** reusing the reset link failed the second time (`used=True`). The real
  flaw was horizontal — lina redirected another user's mail to herself; a
  single-use token does not help once the attacker receives the link.
- **15:** yes, all three CSRF conditions held: a worthwhile action (a grade), a
  session that rested on the cookie alone, and guessable parameters (`grade`).
  The login response's `session` cookie had no `SameSite`.
- **16:** the browser sent the `session` cookie because it attaches to any
  request to the portal's origin. The attack page (`:8000`) and portal
  (`:5002`) are different origins but the **same site** (`127.0.0.1`), so
  `SameSite=Lax` would **not** stop it. The same-origin policy hides the
  *response* from lina, but the state change already happened on the server.
- **17:** a link is a top-level GET; `SameSite=Lax` still sends the cookie for
  top-level navigations, so a `GET`-based release slipped through — which is why
  release had to become POST-only.
- **20:** check the role **before** loading the object, or a 403-vs-404
  difference leaks which records exist. A non-owned submission returns 404 for
  the same reason.
- **21 / 22:** above. In this lab `SameSite=Lax` stops neither attack because
  both pages share the `127.0.0.1` site; the **CSRF token** is the real defence
  (step 16 blocked by the missing token on an auto-POST, step 17 blocked by
  release being POST-only + token).

## N1–N4 (steps 25–28)

Rows added/changed above (chair → `view_gradebook`; `submit`, `change_grade`,
`grade` conditions extended). New fact for N2: the `Extension(user_id,
assignment_id)` model in `portal/models.py`. N3 reads the network from
`request.remote_addr` (10.0.0.0/8, 127.0.0.0/8 = campus), **never** from a
forwarded header, so an outside client cannot claim campus. Twelve tests in
[`tests/test_extensions.py`](tests/test_extensions.py), with per-rule RBAC/ABAC
notes at the top and a forged-header refusal for N3.
