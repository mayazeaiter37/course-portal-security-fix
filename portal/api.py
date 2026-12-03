from flask import Blueprint, abort, jsonify, request
from flask_login import current_user

from .models import User, db
from .policy import signed_in

bp = Blueprint("api", __name__, url_prefix="/api")


@bp.get("/me")
@signed_in
def me():
    return jsonify(id=current_user.id, username=current_user.username,
                   role=current_user.role, email=current_user.email)


@bp.put("/users/<int:uid>/email")
@signed_in
def set_email(uid):
    # Attack 5: the SERVER chooses whose e-mail changes -- the signed-in user's
    # own. The <id> in the URL is no longer trusted to pick the target, so lina
    # cannot point dr_haddad's mail at herself.
    if uid != current_user.id:
        abort(404)
    new_email = (request.get_json(silent=True) or {}).get("email", "").strip()
    if not new_email:
        abort(400)
    # And she cannot claim an address that already belongs to someone else.
    taken = User.query.filter(User.email == new_email,
                              User.id != current_user.id).first()
    if taken is not None:
        abort(409)
    current_user.email = new_email
    db.session.commit()
    return jsonify(status="ok")
