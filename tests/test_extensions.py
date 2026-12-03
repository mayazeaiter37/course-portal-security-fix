"""Part 4, the four new requirements N1-N4.

Twelve cases, at least two denials per rule. For N3 one case sends a forged
header from an outside address through a real route and expects a refusal.

Which part of each rule is RBAC and which is ABAC:
  N1  RBAC: only a 'chair' holds view_gradebook for this purpose.
      ABAC: the course must be in the chair's own department, and the chair
      holds no grade/change/release permission, so the access is read only.
  N2  RBAC: only a 'student' holds submit.
      ABAC: enrolled in the course AND (before the deadline, OR has an approved
      extension and within 3 days of the deadline) -- it depends on facts about
      this user, this assignment and the clock.
  N3  RBAC: only an 'instructor' holds change_grade.
      ABAC: teaches the course, before the grade deadline, AND the request comes
      from the campus network -- a context fact the client cannot forge.
  N4  RBAC: a 'ta' (or instructor) holds grade.
      ABAC: staff of the course, not released, AND not enrolled in that course.
"""
from datetime import timedelta

import pytest
from conftest import login

from portal.models import (Assignment, Course, CourseTA, Enrollment, Extension,
                           User, db, utcnow)
from portal.policy import can

CAMPUS = {"network": "campus"}
EXTERNAL = {"network": "external"}


def _mk_user(username, role, department="CS"):
    u = User(username=username, role=role, department=department,
             email=f"{username}@portal.lab")
    u.set_password("Portal1234!", method="pbkdf2:sha256:1000")
    db.session.add(u)
    db.session.flush()
    return u


# --------------------------------------------------------------------------- #
# N1: a department chair may VIEW grades of courses in their own department.
# --------------------------------------------------------------------------- #
def test_n1_chair_views_gradebook_in_own_department(world):
    assert world["chair"].department == world["cmps215"].department
    assert can(world["chair"], "view_gradebook", world["cmps215"], CAMPUS) is True


def test_n1_chair_cannot_change_grades(world):   # denial: read only
    assert can(world["chair"], "change_grade", world["sub_rel_215"], CAMPUS) is False


def test_n1_chair_cannot_view_other_department(world):   # denial: other dept
    math = Course(code="MATH 101", title="Calculus", department="MATH",
                  grade_deadline=utcnow() + timedelta(days=30), materials="")
    db.session.add(math)
    db.session.flush()
    assert can(world["chair"], "view_gradebook", math, CAMPUS) is False


# --------------------------------------------------------------------------- #
# N2: a student with an approved extension may submit up to 3 days late.
# --------------------------------------------------------------------------- #
def test_n2_late_without_extension_is_denied(world):   # denial
    assert can(world["lina"], "submit", world["a3_late"], CAMPUS) is False


def test_n2_late_with_extension_is_allowed(world):
    db.session.add(Extension(user_id=world["lina"].id,
                             assignment_id=world["a3_late"].id))
    db.session.commit()
    assert can(world["lina"], "submit", world["a3_late"], CAMPUS) is True


def test_n2_extension_does_not_help_after_three_days(world):   # denial
    old = Assignment(course_id=world["cmps215"].id, title="A0 Older",
                     deadline=utcnow() - timedelta(days=4))
    db.session.add(old)
    db.session.flush()
    db.session.add(Extension(user_id=world["lina"].id, assignment_id=old.id))
    db.session.commit()
    assert can(world["lina"], "submit", old, CAMPUS) is False


# --------------------------------------------------------------------------- #
# N3: an instructor may change a released grade only from the campus network.
# --------------------------------------------------------------------------- #
def test_n3_change_grade_from_campus_is_allowed(world):
    assert can(world["dr_haddad"], "change_grade", world["sub_rel_215"], CAMPUS) is True


def test_n3_change_grade_from_external_is_denied(world):   # denial
    assert can(world["dr_haddad"], "change_grade", world["sub_rel_215"], EXTERNAL) is False


def test_n3_forged_campus_header_from_outside_is_refused(client):   # denial, forged header
    login(client, "dr_haddad")
    r = client.post("/submissions/1/change", data={"grade": "A+"},
                    headers={"X-Forwarded-For": "10.0.0.5"},   # claims campus
                    environ_base={"REMOTE_ADDR": "203.0.113.9"})  # really outside
    assert r.status_code == 403


# --------------------------------------------------------------------------- #
# N4: a TA who is also enrolled in a course must never grade that course.
# --------------------------------------------------------------------------- #
def test_n4_enrolled_ta_cannot_grade_own_course(world):   # denial: rana TAs & studies CMPS 202
    assert world["cmps202"].id in world["rana_ta"].assists
    assert world["cmps202"].id in world["rana_ta"].enrolled_in
    assert can(world["rana_ta"], "grade", world["sub_open_202"], CAMPUS) is False


def test_n4_plain_ta_can_still_grade(world):   # control: omar TAs CMPS 215, not enrolled
    assert can(world["omar_ta"], "grade", world["sub_open_215"], CAMPUS) is True


def test_n4_newly_enrolled_ta_is_denied(world):   # denial
    ta = _mk_user("ta_student", "ta")
    db.session.add(CourseTA(user_id=ta.id, course_id=world["cmps215"].id))
    db.session.add(Enrollment(user_id=ta.id, course_id=world["cmps215"].id))
    db.session.commit()
    assert can(ta, "grade", world["sub_open_215"], CAMPUS) is False
