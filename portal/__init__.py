import os

from flask import Flask, Response
from flask_login import LoginManager

from .models import User, db


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config["SECRET_KEY"] = os.environ.get("PORTAL_SECRET", "dev-only-change-me")

    # Session cookie hardening (Part 4, step 22).
    #   HttpOnly  - a script cannot read the cookie. Works over plain http.
    #   SameSite=Lax - the browser does not attach the cookie to cross-site
    #                  POSTs, and only to top-level cross-site GETs. Works over
    #                  plain http. This alone does NOT stop the lab's attacks
    #                  (both origins are 127.0.0.1, i.e. the same site), which is
    #                  why the CSRF token is the real defence.
    #   Secure    - the cookie is sent over HTTPS only. We CANNOT enable it on a
    #               plain http:// lab server or the browser would drop the
    #               cookie; it needs HTTPS. Turn it on in production.
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = False  # needs HTTPS; off for the lab
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + os.path.join(
        app.instance_path, "portal.db")
    if os.environ.get("PORTAL_DB"):  # tooling hook: an explicit SQLite file path
        app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + os.environ["PORTAL_DB"]
    if test_config:
        app.config.update(test_config)
    os.makedirs(app.instance_path, exist_ok=True)

    db.init_app(app)
    login_manager = LoginManager()
    login_manager.login_view = "auth.login"
    login_manager.init_app(app)

    @login_manager.user_loader
    def load_user(uid):
        return db.session.get(User, int(uid))

    from . import auth
    app.register_blueprint(auth.bp)
    from . import api, courses, staff
    app.register_blueprint(courses.bp)
    app.register_blueprint(staff.bp)
    app.register_blueprint(api.bp)

    from . import policy

    @app.get("/robots.txt")
    @policy.public
    def robots():
        return Response("User-agent: *\nDisallow: /registrar-x9k2\n", mimetype="text/plain")

    # One hook, in front of every route (Part 4, steps 19-22).
    policy.install(app)

    with app.app_context():
        db.create_all()
        if not app.config.get("TESTING") and User.query.first() is None:
            from .seed import seed
            seed()
    return app
