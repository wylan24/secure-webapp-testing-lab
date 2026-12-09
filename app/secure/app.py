"""Notes and Data Import - a small Flask app used for security training.

THIS IS THE REMEDIATED ("after") VERSION. Each fix is marked with its test case ID.
"""
import os
import secrets
from functools import wraps

from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect

import db
import importer
from passwords import hash_password, verify_password
from seed import seed

app = Flask(__name__)

# SWA-CONF-01 fix: the secret key comes from the environment (or a secrets
# manager), never from source code. If it is not set, a random key is generated
# at start-up: sessions then end when the app restarts, which is safe.
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

app.config.update(
    SHOW_TRAINING_BANNER=False,
    # SWA-CONF-02 fix: session cookie is HttpOnly (no JavaScript access), Secure
    # (HTTPS only), SameSite=Lax (not sent on cross-site POSTs) and uses the
    # __Host- prefix (browser enforces Secure, Path=/ and no Domain attribute).
    SESSION_COOKIE_NAME="__Host-session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

# SWA-CONF-02 fix: security headers sent on every response.
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    ),
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    # same-origin (not no-referrer): Flask-WTF checks the Referer on HTTPS POSTs.
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}

# SWA-SESS-01 fix: every POST must carry a valid per-session CSRF token
# (hidden csrf_token field in each form). Requests without it get 400.
csrf = CSRFProtect(app)

# SWA-ATHN-01 fix: rate limiter for login attempts. In-memory storage works
# because the container runs one process; use Redis or similar when scaling out.
limiter = Limiter(get_remote_address, app=app, storage_uri="memory://")
DUMMY_HASH = hash_password("dummy-password-for-timing")


@app.errorhandler(429)
def too_many_attempts(_exc):
    flash("Too many failed login attempts. Wait a minute and try again.")
    return render_template("login.html"), 429


# SWA-CONF-01 fix: generic error pages. No stack traces, file paths or
# framework versions are shown to the user; details go to the server log.
@app.errorhandler(404)
def not_found(_exc):
    return render_template("error.html", message="Page not found."), 404


@app.errorhandler(500)
def server_error(_exc):
    app.logger.exception("Unhandled error")
    return render_template("error.html", message="Something went wrong."), 500


app.teardown_appcontext(db.close_db)
with app.app_context():
    seed()


@app.after_request
def set_security_headers(response):
    response.headers.update(SECURITY_HEADERS)
    if request.endpoint != "static":
        # Pages can contain private notes: do not let browsers or proxies cache them.
        response.headers["Cache-Control"] = "no-store"
    return response


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


@app.before_request
def load_user():
    uid = session.get("user_id")
    g.user = None
    if uid is not None:
        g.user = db.get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.get("/")
def index():
    notes = []
    if g.user:
        notes = db.get_db().execute(
            "SELECT id, title FROM notes WHERE owner_id = ? ORDER BY id", (g.user["id"],)
        ).fetchall()
    return render_template("index.html", notes=notes)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not username or len(password) < 8:
            flash("Username required and password must be at least 8 characters.")
            return render_template("register.html"), 400
        conn = db.get_db()
        if conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            flash("That username is taken.")
            return render_template("register.html"), 400
        conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, hash_password(password)),
        )
        conn.commit()
        flash("Account created. Please log in.")
        return redirect(url_for("login"))
    return render_template("register.html")


def _login_username_key():
    # Triaged false positive: this is a rate-limit key for Flask-Limiter, not a
    # view, so the string is never sent to the browser.
    return "login-user:" + request.form.get("username", "").strip().lower()  # nosemgrep: python.flask.security.audit.directly-returned-format-string.directly-returned-format-string


def _failed_login(response):
    return response.status_code == 401


# SWA-ATHN-01 fix: throttle failed logins per username (stops guessing one
# account from many IPs) and per client IP (stops spraying many accounts).
# Only failed attempts count, so normal users are not slowed down. Limits are
# short (per minute) to avoid letting an attacker lock real users out for long.
@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"], key_func=_login_username_key, deduct_when=_failed_login)
@limiter.limit("20 per minute", methods=["POST"], deduct_when=_failed_login)
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        user = db.get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        # Check a dummy hash when the user does not exist, so response time does
        # not reveal which usernames are registered.
        stored = user["password_hash"] if user else DUMMY_HASH
        if verify_password(stored, password) and user:
            session.clear()
            session["user_id"] = user["id"]
            return redirect(url_for("index"))
        flash("Invalid username or password.")
        return render_template("login.html"), 401
    return render_template("login.html")


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/notes/new", methods=["GET", "POST"])
@login_required
def new_note():
    if request.method == "POST":
        conn = db.get_db()
        conn.execute(
            "INSERT INTO notes (owner_id, title, body) VALUES (?, ?, ?)",
            (g.user["id"], request.form.get("title", ""), request.form.get("body", "")),
        )
        conn.commit()
        return redirect(url_for("index"))
    return render_template("note_form.html", note=None)


def get_note(note_id):
    # SWA-ATHZ-01 fix: look the note up by id AND owner. A note that exists but
    # belongs to someone else gives the same 404 as a missing note, so ids
    # cannot be used to discover other users' notes.
    note = db.get_db().execute(
        "SELECT * FROM notes WHERE id = ? AND owner_id = ?", (note_id, g.user["id"])
    ).fetchone()
    if note is None:
        abort(404)
    return note


@app.get("/notes/<int:note_id>")
@login_required
def view_note(note_id):
    return render_template("note.html", note=get_note(note_id))


@app.route("/notes/<int:note_id>/edit", methods=["GET", "POST"])
@login_required
def edit_note(note_id):
    note = get_note(note_id)
    if request.method == "POST":
        conn = db.get_db()
        conn.execute(
            # Defence in depth: the UPDATE is also scoped to the owner.
            "UPDATE notes SET title = ?, body = ? WHERE id = ? AND owner_id = ?",
            (request.form.get("title", ""), request.form.get("body", ""), note["id"], g.user["id"]),
        )
        conn.commit()
        return redirect(url_for("view_note", note_id=note["id"]))
    return render_template("note_form.html", note=note)


@app.get("/search")
@login_required
def search():
    q = request.args.get("q", "")
    results = []
    if q:
        # SWA-INPV-01 fix: parameterised query. The driver sends q as data, never
        # as SQL, so quotes in q cannot change the statement.
        sql = "SELECT id, title, body FROM notes WHERE owner_id = ? AND title LIKE ?"
        results = db.get_db().execute(sql, (g.user["id"], f"%{q}%")).fetchall()
    return render_template("search.html", q=q, results=results)


@app.route("/comments", methods=["GET", "POST"])
def comments():
    conn = db.get_db()
    if request.method == "POST":
        if g.user is None:
            return redirect(url_for("login", next=request.path))
        body = request.form.get("body", "").strip()
        if body:
            conn.execute(
                "INSERT INTO comments (author, body) VALUES (?, ?)", (g.user["username"], body)
            )
            conn.commit()
        return redirect(url_for("comments"))
    rows = conn.execute("SELECT author, body FROM comments ORDER BY id DESC").fetchall()
    return render_template("comments.html", comments=rows)


@app.route("/import", methods=["GET", "POST"])
@login_required
def import_data():
    conn = db.get_db()
    if request.method == "POST":
        url = request.form.get("url", "").strip()
        try:
            rows = importer.parse_csv(importer.fetch(url))
        except importer.ImportFailed as exc:
            flash(str(exc))
            return render_template("import.html", rows=[], url=url), 400
        for name, value in rows:
            conn.execute(
                "INSERT INTO imported_rows (owner_id, source_url, name, value) VALUES (?, ?, ?, ?)",
                (g.user["id"], url, name, value),
            )
        conn.commit()
        flash(f"Imported {len(rows)} rows.")
        return redirect(url_for("import_data"))
    rows = conn.execute(
        "SELECT source_url, name, value FROM imported_rows WHERE owner_id = ? ORDER BY id DESC",
        (g.user["id"],),
    ).fetchall()
    return render_template("import.html", rows=rows, url="")


if __name__ == "__main__":
    # SWA-CONF-01 fix: debug mode off. This entry point is for local development
    # only; the container runs gunicorn (see Dockerfile).
    # DEV_TLS=adhoc serves a throwaway self-signed certificate (needs the
    # "cryptography" package), because the session cookie is Secure-only.
    ssl_context = "adhoc" if os.environ.get("DEV_TLS") == "adhoc" else None
    app.run(
        host=os.environ.get("HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", "8000")),
        debug=False,
        ssl_context=ssl_context,
    )
