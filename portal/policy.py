"""Access control policy for the Course Portal (Level 4, Part 4).

This single module is the whole access-control model. Nothing outside it decides
who may do what; the views only carry out an action once the hook has allowed it.

  ROLE_PERMISSIONS   RBAC: which permissions each role could ever use.
  CONDITIONS         ABAC: one function per permission, (user, obj, ctx) -> bool.
  can()              step 1 RBAC (does the role hold the permission), then
                     step 2 ABAC (does the condition hold). Anything unknown is
                     denied -- a permission nobody defined returns False.
  requires()/public()/signed_in()
                     declared above each route to say what it needs.
  install(app)       one before_request hook that checks EVERY request, a CSRF
                     check for every state-changing request, and the context
                     processor + error pages.

The model also enforces the four extensions N1-N4 (see the comments on
view_gradebook, submit, change_grade and grade).
"""

import hmac
import ipaddress
import logging
import secrets
from datetime import timedelta

from flask import (abort, current_app, g, render_template_string, request,
                   session)

from .models import (Assignment, Course, Extension, Submission, User, db,
                     utcnow)

log = logging.getLogger("portal.policy")

# Methods that change data. They need a valid CSRF token.
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

# The campus network: the lab accepts these ranges as "campus" (N3).
CAMPUS_NETS = [ipaddress.ip_network("10.0.0.0/8"),
               ipaddress.ip_network("127.0.0.0/8")]


# --------------------------------------------------------------------------- #
# RBAC: the role table. A role may only ever use the permissions listed here.
# --------------------------------------------------------------------------- #
ROLE_PERMISSIONS = {
    "student":    {"view_material", "submit", "view_grade"},
    "ta":         {"view_material", "grade", "view_gradebook"},
    "instructor": {"view_material", "create_assignment", "grade",
                   "change_grade", "release_grades", "view_gradebook"},
    "registrar":  {"enroll", "manage_roles", "assign_staff"},
    # N1: a department chair may VIEW (not change) the grades of courses in
    # their own department. Read only -- no grade/change_grade/release_grades.
    "chair":      {"view_gradebook"},
}


# --------------------------------------------------------------------------- #
# ABAC: one condition per permission. (user, obj, ctx) -> bool.
# ctx is a dict the server builds for every request; ctx["network"] is
# "campus" or "external", ctx["now"] is the server's clock.
# --------------------------------------------------------------------------- #
def _now(ctx):
    """Always the server's clock, never a value the client can set."""
    now = (ctx or {}).get("now")
    return now if now is not None else utcnow()


def _view_material(u, obj, ctx):            # R1
    return obj is not None and (obj.id in u.enrolled_in or obj.id in u.staff_of)


def _submit(u, obj, ctx):                   # R2 (+ N2 extension)
    if obj is None or obj.course_id not in u.enrolled_in:
        return False
    now = _now(ctx)
    if now < obj.deadline:
        return True
    # N2: a student with an approved extension may submit up to 3 days late.
    if _has_extension(u, obj) and now < obj.deadline + timedelta(days=3):
        return True
    return False


def _view_grade(u, obj, ctx):               # R3
    # Own submission, and only once it is released. Not-own is handled as a
    # 404 by the hook so the attacker cannot even learn the record exists.
    return obj is not None and obj.student_id == u.id and bool(obj.released)


def _create_assignment(u, obj, ctx):        # R4
    return obj is not None and obj.id in u.teaches


def _grade(u, obj, ctx):                    # R5 (+ N4)
    if obj is None or obj.course_id not in u.staff_of or obj.released:
        return False
    # N4: a TA who is also enrolled in a course must never grade that course.
    if obj.course_id in u.enrolled_in:
        return False
    return True


def _change_grade(u, obj, ctx):             # R5 (+ N3)
    if obj is None or obj.course_id not in u.teaches:
        return False
    if _now(ctx) >= obj.course.grade_deadline:
        return False
    # N3: a released grade may only be changed from the campus network. The
    # network is decided from request.remote_addr, which the client cannot set.
    if (ctx or {}).get("network") != "campus":
        return False
    return True


def _view_gradebook(u, obj, ctx):           # attack 2 (+ N1)
    if obj is None:
        return False
    if u.role in ("ta", "instructor"):
        return obj.id in u.staff_of
    if u.role == "chair":                    # N1: own department, read only
        return obj.department == u.department
    return False


def _release_grades(u, obj, ctx):           # attack 3
    return obj is not None and obj.id in u.teaches


def _always(u, obj, ctx):                   # enroll / manage_roles / assign_staff
    return True


CONDITIONS = {
    "view_material":     _view_material,
    "submit":            _submit,
    "view_grade":        _view_grade,
    "create_assignment": _create_assignment,
    "grade":             _grade,
    "change_grade":      _change_grade,
    "enroll":            _always,       # R6: registrar, no further condition
    "view_gradebook":    _view_gradebook,
    "release_grades":    _release_grades,
    "manage_roles":      _always,       # registrar only (RBAC does the work)
    "assign_staff":      _always,       # registrar only (RBAC does the work)
}


def _has_extension(user, assignment):
    """N2 fact the portal did not store before: an approved extension."""
    return db.session.query(Extension).filter_by(
        user_id=user.id, assignment_id=assignment.id).first() is not None


def can(user, perm, obj=None, ctx=None):
    """Step 1: does the role hold the permission? Step 2: does the condition
    hold? A permission nobody defined, or a user without it, is denied."""
    if user is None:
        return False
    perms = ROLE_PERMISSIONS.get(getattr(user, "role", None), ())
    if perm not in perms:
        return False
    cond = CONDITIONS.get(perm)
    if cond is None:
        return False
    try:
        return bool(cond(user, obj, ctx or {}))
    except Exception:          # a broken condition denies, it never allows
        return False


# --------------------------------------------------------------------------- #
# Route declarations. Each route says what it needs, right next to the route.
# --------------------------------------------------------------------------- #
def requires(perm, load=None, deny=403):
    """Declare the permission a route needs and how to load its object.

    load is a zero-argument callable (it reads request.view_args / request.form)
    that returns the object the request is about, or None. When load is given
    and returns None, the hook answers 404. deny is the status for an ABAC
    refusal on this route (404 on record routes, so existence stays hidden)."""
    def deco(f):
        f._policy = {"kind": "perm", "perm": perm, "load": load, "deny": deny}
        return f
    return deco


def public(f):
    """No authentication and no CSRF token needed (login, robots, forgot...)."""
    f._policy = {"kind": "public"}
    return f


def signed_in(f):
    """Any signed-in user may use it; no per-object permission."""
    f._policy = {"kind": "signed_in"}
    return f


# Loaders -- small helpers so route declarations stay one line each.
def course_from_url(key="cid"):
    return lambda: db.session.get(Course, request.view_args.get(key))


def assignment_from_url(key="aid"):
    return lambda: db.session.get(Assignment, request.view_args.get(key))


def submission_from_url(key="sid"):
    return lambda: db.session.get(Submission, request.view_args.get(key))


def course_from_form(key="course_id"):
    def _load():
        raw = request.form.get(key)
        try:
            return db.session.get(Course, int(raw))
        except (TypeError, ValueError):
            return None
    return _load


# --------------------------------------------------------------------------- #
# Request context + CSRF
# --------------------------------------------------------------------------- #
def _network_of(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "external"
    return "campus" if any(addr in net for net in CAMPUS_NETS) else "external"


def build_ctx():
    # The network comes from the socket address, not from any header the client
    # can forge (so X-Forwarded-For cannot turn "external" into "campus").
    return {"network": _network_of(request.remote_addr or ""),
            "now": utcnow()}


def new_csrf_token():
    """A fresh, unguessable token. Call at login so a pre-login token dies."""
    token = secrets.token_urlsafe(32)
    session["csrf_token"] = token
    return token


def _submitted_token():
    return (request.headers.get("X-CSRF-Token")
            or request.form.get("csrf_token")
            or "")


def _csrf_ok():
    expected = session.get("csrf_token")
    if not expected:
        return False
    return hmac.compare_digest(str(expected), str(_submitted_token()))


# --------------------------------------------------------------------------- #
# The one hook that guards every request.
# --------------------------------------------------------------------------- #
def install(app):
    @app.context_processor
    def _inject_csrf():
        return {"csrf_token": lambda: session.get("csrf_token", "")}

    @app.before_request
    def guard():
        endpoint = request.endpoint
        # Flask could not route the request: let it 404 on its own.
        if endpoint is None:
            return None
        # Static files are always public.
        if endpoint == "static":
            return None

        view = app.view_functions.get(endpoint)
        meta = getattr(view, "_policy", None)

        # A route with no rule is DENIED, not left open. A route someone forgets
        # to declare is refused (test_8 adds exactly such a route).
        if meta is None:
            return _deny(403, "no rule declared for %s" % endpoint)

        kind = meta["kind"]
        if kind == "public":
            return None

        # From here the user must be signed in.
        from flask_login import current_user
        if not current_user.is_authenticated:
            return _deny(401, "not signed in")

        # CSRF: every state-changing request must carry this session's token.
        # This lives in the hook so no route can skip it.
        if request.method in UNSAFE_METHODS and not _csrf_ok():
            return _deny(403, "missing or invalid CSRF token")

        if kind == "signed_in":
            return None

        # kind == "perm": vertical check first (what can an attacker learn if we
        # loaded the object before checking the role? the object's existence).
        perm = meta["perm"]
        role = getattr(current_user, "role", None)
        if perm not in ROLE_PERMISSIONS.get(role, ()):
            return _deny(403, "role %s lacks %s" % (role, perm))

        # Then load the object (if any) and run the condition.
        load = meta["load"]
        if load is not None:
            obj = load()
            if obj is None:
                return _deny(404, "object not found")
            g.policy_object = obj
            if not can(current_user, perm, obj, build_ctx()):
                # On record routes deny=404 so another student's submission is
                # indistinguishable from one that does not exist.
                return _deny(meta["deny"], "condition failed for %s" % perm)
        return None

    @app.errorhandler(401)
    def _e401(e):
        return render_template_string(_SHORT, code=401, msg="Sign in required."), 401

    @app.errorhandler(403)
    def _e403(e):
        return render_template_string(_SHORT, code=403, msg="Not allowed."), 403

    @app.errorhandler(404)
    def _e404(e):
        return render_template_string(_SHORT, code=404, msg="Not found."), 404


def _deny(code, reason):
    # Log every denial on the server; show the user a short page with no detail.
    log.warning("denied %s %s (%s): %s",
                request.method, request.path, code, reason)
    abort(code)


_SHORT = ("<!doctype html><title>{{ code }}</title>"
          "<h1>{{ code }}</h1><p>{{ msg }}</p>")
