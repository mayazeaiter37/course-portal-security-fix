# Step 24 evidence — every attack REFUSED on the FIXED portal

```

########################################################################
# FIXED  http://127.0.0.1:5003
########################################################################

== Attack 6 — unprotected registrar console (vertical) ==
  GET /robots.txt (leaks the hidden path)
    -> HTTP 200   User-agent: * Disallow: /registrar-x9k2 
  POST /registrar-x9k2/role  username=lina role=instructor
    -> HTTP 403   <!doctype html><title>403</title><h1>403</h1><p>Not allowed.</p>
  GET /api/me
    -> HTTP 200   {"email":"lina@portal.lab","id":6,"role":"student","username":"lina"} 
    >>> REFUSED (fixed)

== Attack 7 — role stored in a cookie (vertical) ==
  GET /gradebook/1 as plain lina
    -> HTTP 403   <!doctype html><title>403</title><h1>403</h1><p>Not allowed.</p>
  GET /gradebook/1 after setting cookie role=ta
    -> HTTP 403   <!doctype html><title>403</title><h1>403</h1><p>Not allowed.</p>
    >>> REFUSED (fixed)
  GET /gradebook/1 with NO session, cookie role=ta
    -> HTTP 401   <!doctype html><title>401</title><h1>401</h1><p>Sign in required.</p>
    (vuln: gradebook never checks for a signed-in user)

== Attack 8 — HTTP method bypass on release (vertical) ==
  POST /staff/release/1
    -> HTTP 403   <!doctype html><title>403</title><h1>403</h1><p>Not allowed.</p>
  GET  /staff/release/1  (same action, different method)
    -> HTTP 405   <!doctype html> <html lang=en> <title>405 Method Not Allowed</title> <h1>Method Not Allowe…
    gradebook shows A2 released: False
    >>> REFUSED (fixed)

== Attack 9 — IDOR: read other students' submissions (horizontal) ==
  GET /submissions/1
    -> HTTP 200   <!doctype html> <html lang="en"> <head>   <meta charset="utf-8">   <meta name="viewport" c…
  GET /submissions/2
    -> HTTP 404   <!doctype html><title>404</title><h1>404</h1><p>Not found.</p>
  GET /submissions/3
    -> HTTP 404   <!doctype html><title>404</title><h1>404</h1><p>Not found.</p>
  GET /submissions/4
    -> HTTP 404   <!doctype html><title>404</title><h1>404</h1><p>Not found.</p>
    >>> REFUSED (fixed)

== Attacks 10-12 — point mail, get reset link, take over dr_haddad ==
  GET /api/me (lina's id + email)
    -> HTTP 200   {"email":"lina@portal.lab","id":6,"role":"student","username":"lina"} 
  PUT /api/users/2/email  {"email":"lina@portal.lab"}
    -> HTTP 404   <!doctype html><title>404</title><h1>404</h1><p>Not found.</p>
  PUT refused — the takeover chain cannot start
    -> HTTP 404   <!doctype html><title>404</title><h1>404</h1><p>Not found.</p>
    >>> REFUSED (fixed)

== Attack 13 — skip step 1 of a grade change (context) ==
  POST /submissions/1/change  (step 1)
    -> HTTP 403   <!doctype html><title>403</title><h1>403</h1><p>Not allowed.</p>
  POST /submissions/1/change/confirm  (step 2, skipping step 1)
    -> HTTP 403   <!doctype html><title>403</title><h1>403</h1><p>Not allowed.</p>
    >>> REFUSED (fixed)

== Attack 14 — forge the Referer to add yourself as TA (context) ==
  GET /courses/2/materials (lina not in CMPS 202)
    -> HTTP 403   <!doctype html><title>403</title><h1>403</h1><p>Not allowed.</p>
  POST /courses/2/staff/add  (no Referer)
    -> HTTP 403   <!doctype html><title>403</title><h1>403</h1><p>Not allowed.</p>
  POST /courses/2/staff/add  Referer: …/registrar
    -> HTTP 403   <!doctype html><title>403</title><h1>403</h1><p>Not allowed.</p>
  GET /courses/2/materials again
    -> HTTP 403   <!doctype html><title>403</title><h1>403</h1><p>Not allowed.</p>
    >>> REFUSED (fixed)

== Attack 16 — CSRF: cross-site auto-POST sets a grade (no token) ==
  POST /submissions/2/grade  grade=A+  (session cookie only, no token)
    -> HTTP 403   <!doctype html><title>403</title><h1>403</h1><p>Not allowed.</p>
    >>> REFUSED (fixed)

== Attack 17 — CSRF: a single link releases the grades (GET) ==
  GET /staff/release/1  (a plain link dr_haddad clicks)
    -> HTTP 405   <!doctype html> <html lang=en> <title>405 Method Not Allowed</title> <h1>Method Not Allowe…
    >>> REFUSED (fixed)

== Legitimate use still works (step 24) ==
  lina GET /submissions/1 (her own)
    -> HTTP 200   <!doctype html> <html lang="en"> <head>   <meta charset="utf-8">   <meta name="viewport" c…
  lina GET /courses/1/materials
    -> HTTP 200   <!doctype html> <html lang="en"> <head>   <meta charset="utf-8">   <meta name="viewport" c…
  dr_haddad grade WITH token
    -> HTTP 200   Grade for submission 2 set to B.
  dr_haddad grade WITHOUT token (same request)
    -> HTTP 403   <!doctype html><title>403</title><h1>403</h1><p>Not allowed.</p>
    the token is required; the cookie alone is not enough
```
