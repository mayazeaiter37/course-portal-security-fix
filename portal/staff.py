from markupsafe import escape
from datetime import datetime

from flask import Blueprint, render_template, request
from flask_login import current_user

from .models import Assignment, Course, CourseTA, Enrollment, Submission, User, db
from .policy import course_from_form, course_from_url, requires

bp = Blueprint("staff", __name__)


@bp.post("/staff/release/<int:cid>")
# Attack 3 / step 8: releasing grades is a state change, so it is POST only.
# A GET can no longer reach it (a bare link cannot release grades), and the
# policy decides who may (release_grades).
@requires("release_grades", load=course_from_url("cid"))
def release(cid):
    course = db.get_or_404(Course, cid)
    for sub in Submission.query.join(Assignment).filter(Assignment.course_id == cid):
        sub.released = True
    db.session.commit()
    return f"Grades released for {escape(course.code)}."


@bp.get("/staff/assignments/new")
@requires("create_assignment")   # form page: instructors only (RBAC)
def new_assignment_form():
    return render_template("course_new_assignment.html")


@bp.post("/staff/assignments/new")
@requires("create_assignment", load=course_from_form("course_id"))
def new_assignment():
    cid = int(request.form["course_id"])
    deadline = datetime.fromisoformat(request.form["deadline"])
    db.session.add(Assignment(course_id=cid, title=request.form["title"],
                              deadline=deadline))
    db.session.commit()
    return f"Assignment added to course {cid}."


@bp.get("/registrar-x9k2")
# Attack 1: the console no longer relies on a secret path. A student who learns
# the path is still refused, because the policy requires a registrar.
@requires("manage_roles")
def registrar_console():
    return render_template("registrar_console.html", users=User.query.all())


@bp.post("/registrar-x9k2/role")
@requires("manage_roles")
def set_role():
    user = User.query.filter_by(username=request.form["username"]).first_or_404()
    user.role = request.form["role"]
    db.session.commit()
    return f"Role of {escape(user.username)} set to {escape(user.role)}."


@bp.post("/registrar-x9k2/enroll")
@requires("enroll")
def enroll():
    user = User.query.filter_by(username=request.form["username"]).first_or_404()
    cid = int(request.form["course_id"])
    db.session.add(Enrollment(user_id=user.id, course_id=cid))
    db.session.commit()
    return f"{escape(user.username)} enrolled in course {cid}."


@bp.get("/registrar")
@requires("assign_staff")
def registrar():
    return render_template("registrar.html", courses=Course.query.all())


@bp.post("/courses/<int:cid>/staff/add")
# Attack 7: the decision no longer looks at the Referer (a value the client
# writes). The policy requires a registrar; a forged Referer changes nothing.
@requires("assign_staff", load=course_from_url("cid"))
def add_ta(cid):
    course = db.get_or_404(Course, cid)
    user = User.query.filter_by(username=request.form["username"]).first_or_404()
    db.session.add(CourseTA(user_id=user.id, course_id=cid))
    db.session.commit()
    return f"{escape(user.username)} added as TA of {escape(course.code)}."
