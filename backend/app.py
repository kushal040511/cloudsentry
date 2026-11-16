import os
import sys

from dotenv import load_dotenv
from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from flask_cors import CORS

load_dotenv()

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
FRONTEND_DIR = os.path.join(ROOT, "frontend")
if ROOT not in sys.path:  # allows `python backend/app.py` as well as `python -m backend.app`
    sys.path.insert(0, ROOT)


def create_app(config: dict | None = None):
    app = Flask(
        __name__,
        template_folder=os.path.join(FRONTEND_DIR, "templates"),
        static_folder=os.path.join(FRONTEND_DIR, "static"),
    )
    instance = os.path.join(ROOT, "instance")
    os.makedirs(instance, exist_ok=True)
    demo = os.getenv("DEMO_MODE", "true").lower() == "true"
    app.config.update(
        SECRET_KEY=os.getenv("SECRET_KEY", "dev-secret-key"),
        DEMO_MODE=demo,
        DEMO_SOURCE=os.path.join(ROOT, "demo"),
        STATE_DIR=os.path.join(instance, "demo_state" if demo else "live_snapshot"),
        SQLALCHEMY_DATABASE_URI=os.getenv("DATABASE_URL", "sqlite:///" + os.path.join(instance, "cloudsentry.db")),
        AUTH_ENABLED=os.getenv("AUTH_ENABLED", "true").lower() == "true",
        SCHEDULER=os.getenv("CLOUDSENTRY_SCHEDULER", "true").lower() == "true",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    if config:
        app.config.update(config)
    app.json.sort_keys = False   # keep policy documents in their natural order (Version, Statement, ...)
    CORS(app, supports_credentials=False)

    from backend import service
    from backend.api.routes import api
    from backend.auth import check_login, current_user, login_page_required, seed_users
    from backend.audit.log import record
    from backend.models.db import db

    db.init_app(app)
    app.register_blueprint(api)
    with app.app_context():
        db.create_all()
        seed_users()
        service.init_state()

    @app.get("/")
    @login_page_required
    def index():
        return render_template("index.html", demo_mode=app.config["DEMO_MODE"], user=current_user())

    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = None
        if request.method == "POST":
            u = check_login(request.form.get("username", "").strip(), request.form.get("password", ""))
            if u:
                session.clear()
                session["user"], session["role"] = u.username, u.role
                record("login", f"{u.username} signed in ({u.role})", service.mode(), u.username)
                nxt = request.args.get("next") or "/"
                return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else "/")
            error = "Wrong username or password."
            record("login", f"Failed sign-in for '{request.form.get('username', '')[:40]}'", service.mode(), "anonymous", result="failed")
        return render_template("login.html", error=error, demo_mode=app.config["DEMO_MODE"] or bool(os.getenv("AWS_ENDPOINT_URL") or os.getenv("AZURE_EMULATOR_URL")))

    @app.get("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.get("/health")
    def health():
        return jsonify({"status": "ok", "mode": "demo" if app.config["DEMO_MODE"] else "live"})

    if not app.config["DEMO_MODE"] and not app.config.get("TESTING"):
        # .env points at a local emulator that isn't running yet -> start it inside this process
        from backend.emulator import ensure_running
        for note in ensure_running():
            print(f" * CloudSentry: {note}")
    if app.config["SCHEDULER"] and not app.config.get("TESTING"):
        from backend.scheduler import start
        start(app)

    return app


if __name__ == "__main__":
    application = create_app()
    print(f" * CloudSentry is ready: open http://127.0.0.1:{int(os.getenv('PORT', 5001))}  (Ctrl+C to stop)")
    application.run(host="127.0.0.1", port=int(os.getenv("PORT", 5001)), debug=True, use_reloader=False)
else:
    app = create_app()
