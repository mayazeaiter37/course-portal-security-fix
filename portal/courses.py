from markupsafe import escape
from flask import Blueprint, render_template, request
from flask_login import current_user

from .models import Assignment, Course, Submission, db
from .policy import (assignment_from_url, course_from_url, requires, signed_in,
                     submission_from_url)

bp = Blueprint("courses", __name__)


@bp.get("/")
@signed_in
def dashboard():
    ids = current_user.enrolled_in | current_user.staff_of
    courses = Course.query.filter(Course.id.in_(ids)).all() if ids else []
    return render_template("dashboard.html", courses=courses)


@bp.get("/courses/<int:cid>/materials")
@requires("view_material", load=course_from_url("cid"))
def materials(cid):
    return render_template("materials.html", course=db.get_or_404(Course, cid))


@bp.post("/assignments/<int:aid>/submit")
@requires("submit", load=assignment_from_url("aid"))
def submit(aid):
    sub = Submission.query.filter_by(assignment_id=aid, student_id=current_user.id).first()
    if sub is None:
        sub = Submission(assignment_id=aid, student_id=current_user.id)
        db.session.add(sub)
    sub.body = request.form.get("body", "")
    db.session.commit()
    return render_template("submission.html", sub=sub)


@bp.get("/submissions/<int:sid>")
# A record route: a submission that is not lina's own answers 404, not 403, so
# she cannot even learn that someone else's submission exists (IDOR, attack 4).
@requires("view_grade", load=submission_from_url("sid"), deny=404)
def view_submission(sid):
    sub = db.get_or_404(Submission, sid)
    return render_template("submission.html", sub=sub)


@bp.post("/submissions/<int:sid>/grade")
@requires("grade", load=submission_from_url("sid"))
def grade(sid):
    sub = db.get_or_404(Submission, sid)
    sub.grade = request.form.get("grade")
    db.session.commit()
    return f"Grade for submission {sub.id} set to {escape(sub.grade)}."


@bp.post("/submissions/<int:sid>/change")
@requires("change_grade", load=submission_from_url("sid"))
def change(sid):
    sub = db.get_or_404(Submission, sid)
    return render_template("change_confirm.html", sub=sub,
                           grade=request.form.get("grade"))


@bp.post("/submissions/<int:sid>/change/confirm")
# Attack 6: step 2 must prove the right for ITSELF. It no longer assumes step 1
# ran; it carries the same change_grade permission as step 1.
@requires("change_grade", load=submission_from_url("sid"))
def change_confirm(sid):
    sub = db.get_or_404(Submission, sid)
    if request.form.get("confirmed") == "true":
        sub.grade = request.form.get("grade")
        db.session.commit()
        return f"Grade for submission {sub.id} changed to {escape(sub.grade)}."
    return "Change cancelled."


@bp.get("/gradebook/<int:cid>")
# Attack 2: the role comes from the policy (the database), never from a cookie.
@requires("view_gradebook", load=course_from_url("cid"))
def gradebook(cid):
    course = db.get_or_404(Course, cid)
    subs = (Submission.query.join(Assignment)
            .filter(Assignment.course_id == cid).all())
    return render_template("gradebook.html", course=course, subs=subs)
