import logging
import os
import re
import secrets
import sqlite3
import time
from functools import wraps
from pathlib import Path
from urllib.parse import urlparse

import click
from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

DB = Path(os.environ.get("DATABASE_PATH", "instance/campusevent.db"))
app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "false").lower() == "true",
    PERMANENT_SESSION_LIFETIME=1800,
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)
if not app.config["SECRET_KEY"]:
    raise RuntimeError("SECRET_KEY belum diatur. Buat file .env berdasarkan .env.example.")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("campusevent")

# Pembatasan percobaan login (anti brute-force) & Captcha SVG
FAILED_LOGINS = {}
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_SECONDS = 60
CAPTCHA_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
STATE_CHANGING_METHODS = ("POST", "PUT", "PATCH", "DELETE")


def db():
    if "db" not in g:
        DB.parent.mkdir(parents=True, exist_ok=True)
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db


@app.teardown_appcontext
def close_db(_):
    c = g.pop("db", None)
    if c:
        c.close()


def init_db():
    db().executescript(
        """
    CREATE TABLE IF NOT EXISTS users(
      id INTEGER PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('admin','user'))
    );
    CREATE TABLE IF NOT EXISTS events(
      id INTEGER PRIMARY KEY,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      location TEXT NOT NULL,
      event_date TEXT NOT NULL,
      quota INTEGER NOT NULL CHECK(quota>0)
    );
    CREATE TABLE IF NOT EXISTS registrations(
      id INTEGER PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
      registered_at TEXT DEFAULT CURRENT_TIMESTAMP,
      UNIQUE(user_id,event_id)
    );
    CREATE TABLE IF NOT EXISTS audit_log(
      id INTEGER PRIMARY KEY,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      username TEXT,
      role TEXT,
      action TEXT NOT NULL,
      detail TEXT,
      ip TEXT
    );
    """
    )
    db().commit()


with app.app_context():
    init_db()
    au, ap = os.getenv("ADMIN_USERNAME"), os.getenv("ADMIN_PASSWORD")
    if au and ap and not db().execute("SELECT id FROM users WHERE username=?", (au,)).fetchone():
        db().execute(
            "INSERT INTO users(username,password_hash,role) VALUES(?,?,?)",
            (au, generate_password_hash(ap), "admin"),
        )
        db().commit()


def audit(action, detail="", username=None, role=None):
    uname = username if username is not None else session.get("username", "-")
    urole = role if role is not None else session.get("role", "-")
    ip = request.remote_addr or "-"
    try:
        db().execute(
            "INSERT INTO audit_log(username,role,action,detail,ip) VALUES(?,?,?,?,?)",
            (uname[:60], urole[:20], action[:40], detail[:200], ip[:45]),
        )
        db().commit()
    except sqlite3.Error:
        pass
    log.info("action=%s user=%s role=%s ip=%s detail=%s", action, uname, urole, ip, detail)


def validate_password(password):
    if len(password) < 8:
        return "Password minimal 8 karakter."
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        return "Password harus mengandung huruf dan angka."
    return None


@app.before_request
def csrf_check():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    if request.method in STATE_CHANGING_METHODS:
        origin = request.headers.get("Origin")
        if origin and urlparse(origin).netloc != request.host:
            audit("CSRF_ORIGIN_DITOLAK", f"origin={origin} path={request.path}")
            abort(400, description="Asal permintaan (Origin) tidak valid.")
        expected = session.get("csrf", "")
        provided = request.form.get("csrf") or request.headers.get("X-CSRF-Token", "")
        if not expected or not provided or not secrets.compare_digest(provided, expected):
            audit("CSRF_GAGAL", f"path={request.path}")
            abort(400, description="Token CSRF tidak valid atau kedaluwarsa. Muat ulang halaman.")


@app.after_request
def headers(r):
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    r.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"
    )
    r.headers["Cache-Control"] = "no-store"
    return r


def login_required(f):
    @wraps(f)
    def w(*a, **k):
        uid = session.get("uid")
        if not uid:
            flash("Login terlebih dahulu.", "warning")
            return redirect(url_for("login"))
        user = db().execute("SELECT id, username, role FROM users WHERE id=?", (uid,)).fetchone()
        if not user:
            session.clear()
            flash("Sesi tidak valid. Silakan login kembali.", "warning")
            return redirect(url_for("login"))
        session["username"] = user["username"]
        session["role"] = user["role"]
        return f(*a, **k)

    return w


def role_required(*roles):
    def decorator(f):
        @wraps(f)
        @login_required
        def w(*a, **k):
            if session.get("role") not in roles:
                audit("AKSES_DITOLAK", f"path={request.path} butuh={','.join(roles)}")
                abort(403)
            return f(*a, **k)

        return w

    return decorator


def admin_required(f):
    return role_required("admin")(f)


@app.cli.command("create-user")
@click.option("--username", prompt=True)
@click.password_option()
@click.option("--role", type=click.Choice(["admin", "user"]), default="user")
def create_user(username, password, role):
    uname = username.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", uname):
        raise click.ClickException("Username harus 3-32 karakter (huruf, angka, _, ., -).")
    err = validate_password(password)
    if err:
        raise click.ClickException(err)
    try:
        db().execute(
            "INSERT INTO users(username,password_hash,role) VALUES(?,?,?)",
            (uname, generate_password_hash(password), role),
        )
        db().commit()
        click.echo("Akun berhasil dibuat.")
    except sqlite3.IntegrityError:
        raise click.ClickException("Username sudah digunakan.")


@app.route("/")
def home():
    return redirect(url_for("dashboard") if session.get("uid") else url_for("login"))


@app.route("/captcha.svg")
def captcha_svg():
    code = "".join(secrets.choice(CAPTCHA_ALPHABET) for _ in range(5))
    session["captcha"] = code
    chars = []
    for idx, ch in enumerate(code):
        x = 22 + idx * 32 + secrets.randbelow(5)
        y = 33 + secrets.randbelow(7) - 3
        rot = secrets.randbelow(25) - 12
        color = "#f2d58e" if idx % 2 == 0 else "#ffffff"
        chars.append(
            f'<text x="{x}" y="{y}" fill="{color}" font-family="Consolas,monospace" '
            f'font-size="24" font-weight="bold" transform="rotate({rot} {x} {y})">{ch}</text>'
        )
    lines = []
    for _ in range(4):
        x1, y1 = secrets.randbelow(180), secrets.randbelow(48)
        x2, y2 = secrets.randbelow(180), secrets.randbelow(48)
        lines.append(
            f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="#3a6ba5" stroke-width="1.4" opacity="0.65"/>'
        )
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="180" height="48" viewBox="0 0 180 48">'
        '<rect width="180" height="48" rx="8" fill="#0b1f3a"/>'
        + "".join(lines)
        + "".join(chars)
        + "</svg>"
    )
    return Response(svg, mimetype="image/svg+xml")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ip = request.remote_addr or "unknown"
        username = request.form.get("username", "").strip()
        key = f"{ip}:{username.lower()}"
        tries, locked_until = FAILED_LOGINS.get(key, (0, 0.0))
        now = time.time()
        if locked_until > now:
            sisa = int(locked_until - now) + 1
            audit("LOGIN_TERKUNCI", f"username={username[:40]}", username=username or "-", role="-")
            flash(f"Terlalu banyak percobaan gagal. Coba lagi dalam {sisa} detik.", "danger")
            return render_template("login.html"), 429

        expected_captcha = session.pop("captcha", "")
        provided_captcha = request.form.get("captcha", "").strip().upper()
        if not expected_captcha or not provided_captcha or not secrets.compare_digest(provided_captcha, expected_captcha):
            tries += 1
            lock_time = now + LOCKOUT_SECONDS if tries >= MAX_LOGIN_ATTEMPTS else 0.0
            FAILED_LOGINS[key] = (tries, lock_time)
            audit("CAPTCHA_GAGAL", f"username={username[:40]} percobaan={tries}", username=username or "-", role="-")
            if lock_time:
                flash(f"Kode keamanan salah. Akun dikunci {LOCKOUT_SECONDS} detik.", "danger")
                return render_template("login.html"), 429
            flash("Kode keamanan tidak cocok. Silakan coba lagi.", "danger")
            return render_template("login.html"), 401

        password = request.form.get("password", "")
        u = db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if u and check_password_hash(u["password_hash"], password):
            FAILED_LOGINS.pop(key, None)
            session.clear()  # cegah session fixation & rotasi CSRF
            session.update(
                uid=u["id"],
                username=u["username"],
                role=u["role"],
                csrf=secrets.token_urlsafe(32),
            )
            session.permanent = True
            audit("LOGIN_BERHASIL", "Verifikasi kode keamanan & kredensial berhasil", username=u["username"], role=u["role"])
            return redirect(url_for("dashboard"))

        tries += 1
        lock_time = now + LOCKOUT_SECONDS if tries >= MAX_LOGIN_ATTEMPTS else 0.0
        FAILED_LOGINS[key] = (tries, lock_time)
        audit("LOGIN_GAGAL", f"username={username[:40]} percobaan={tries}", username=username or "-", role="-")
        if lock_time:
            flash(f"Username atau password salah. Akun dikunci {LOCKOUT_SECONDS} detik.", "danger")
            return render_template("login.html"), 429
        flash("Username atau password salah.", "danger")
        return render_template("login.html"), 401
    return render_template("login.html")


@app.post("/logout")
@login_required
def logout():
    audit("LOGOUT", "Keluar dari portal")
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    stats = (
        db().execute("SELECT COUNT(*) n FROM events").fetchone()["n"],
        db().execute("SELECT COUNT(*) n FROM registrations").fetchone()["n"],
        db().execute("SELECT COUNT(*) n FROM registrations WHERE user_id=?", (session["uid"],)).fetchone()["n"],
    )
    events = db().execute(
        """SELECT e.*, COUNT(r.id) registered,
           MAX(CASE WHEN r.user_id=? THEN 1 ELSE 0 END) is_registered
           FROM events e LEFT JOIN registrations r ON r.event_id=e.id
           GROUP BY e.id ORDER BY e.event_date LIMIT 6""",
        (session["uid"],),
    ).fetchall()
    return render_template("dashboard.html", stats=stats, events=events)


@app.route("/events")
@login_required
def events():
    rows = db().execute(
        """SELECT e.*, COUNT(r.id) registered,
           MAX(CASE WHEN r.user_id=? THEN 1 ELSE 0 END) is_registered
           FROM events e LEFT JOIN registrations r ON r.event_id=e.id
           GROUP BY e.id ORDER BY e.event_date""",
        (session["uid"],),
    ).fetchall()
    return render_template("events.html", events=rows)


def event_data():
    try:
        title = request.form["title"].strip()
        desc = request.form["description"].strip()
        loc = request.form["location"].strip()
        date = request.form["event_date"].strip()
        quota = int(request.form["quota"])
        if not title or not desc or not loc or len(title) > 100 or quota < 1:
            return None
        return title, desc, loc, date, quota
    except (KeyError, ValueError):
        return None


@app.route("/events/new", methods=["GET", "POST"])
@admin_required
def new_event():
    if request.method == "POST":
        d = event_data()
        if not d:
            flash("Periksa kembali data acara.", "danger")
        else:
            db().execute(
                "INSERT INTO events(title,description,location,event_date,quota) VALUES(?,?,?,?,?)",
                d,
            )
            db().commit()
            audit("TAMBAH_EVENT", f"title={d[0]}")
            flash("Acara ditambahkan.", "success")
            return redirect(url_for("events"))
    return render_template("event_form.html", event=None)


@app.route("/events/<int:eid>/edit", methods=["GET", "POST"])
@admin_required
def edit_event(eid):
    e = db().execute("SELECT * FROM events WHERE id=?", (eid,)).fetchone()
    if not e:
        abort(404)
    if request.method == "POST":
        d = event_data()
        if not d:
            flash("Periksa kembali data acara.", "danger")
        else:
            db().execute(
                "UPDATE events SET title=?,description=?,location=?,event_date=?,quota=? WHERE id=?",
                (*d, eid),
            )
            db().commit()
            audit("UBAH_EVENT", f"id={eid} title={d[0]}")
            flash("Acara diperbarui.", "success")
            return redirect(url_for("events"))
    return render_template("event_form.html", event=e)


@app.post("/events/<int:eid>/delete")
@admin_required
def delete_event(eid):
    e = db().execute("SELECT title FROM events WHERE id=?", (eid,)).fetchone()
    if not e:
        abort(404)
    db().execute("DELETE FROM events WHERE id=?", (eid,))
    db().commit()
    audit("HAPUS_EVENT", f"id={eid} title={e['title']}")
    flash("Acara dihapus.", "success")
    return redirect(url_for("events"))


@app.post("/events/<int:eid>/register")
@role_required("user")
def register(eid):
    e = db().execute("SELECT * FROM events WHERE id=?", (eid,)).fetchone()
    if not e:
        abort(404)
    n = db().execute("SELECT COUNT(*) n FROM registrations WHERE event_id=?", (eid,)).fetchone()["n"]
    if n >= e["quota"]:
        flash("Kuota acara penuh.", "warning")
    else:
        try:
            db().execute(
                "INSERT INTO registrations(user_id,event_id) VALUES(?,?)",
                (session["uid"], eid),
            )
            db().commit()
            audit("DAFTAR_EVENT", f"id={eid} title={e['title']}")
            flash("Pendaftaran berhasil.", "success")
        except sqlite3.IntegrityError:
            flash("Kamu sudah terdaftar pada acara ini.", "warning")
    return redirect(url_for("events"))


@app.post("/events/<int:eid>/unregister")
@role_required("user")
def unregister(eid):
    e = db().execute("SELECT title FROM events WHERE id=?", (eid,)).fetchone()
    if not e:
        abort(404)
    db().execute(
        "DELETE FROM registrations WHERE user_id=? AND event_id=?",
        (session["uid"], eid),
    )
    db().commit()
    audit("BATAL_DAFTAR_EVENT", f"id={eid} title={e['title']}")
    flash("Pendaftaran dibatalkan.", "success")
    return redirect(url_for("events"))


@app.route("/admin")
@admin_required
def admin_panel():
    users = db().execute("SELECT id, username, role FROM users ORDER BY role, username").fetchall()
    logs = db().execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 50").fetchall()
    return render_template("admin.html", users=users, logs=logs)


@app.post("/admin/users/create")
@admin_required
def admin_create_user():
    uname = request.form.get("username", "").strip()
    pw = request.form.get("password", "")
    role = request.form.get("role", "user")
    if role not in ("user", "admin"):
        flash("Role tidak valid.", "danger")
        return redirect(url_for("admin_panel"))
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", uname):
        flash("Username harus 3-32 karakter (huruf, angka, _, ., -).", "danger")
        return redirect(url_for("admin_panel"))
    err = validate_password(pw)
    if err:
        flash(err, "danger")
        return redirect(url_for("admin_panel"))
    try:
        db().execute(
            "INSERT INTO users(username,password_hash,role) VALUES(?,?,?)",
            (uname, generate_password_hash(pw), role),
        )
        db().commit()
        audit("BUAT_AKUN", f"username={uname} role={role}")
        flash(f"Akun {uname} ({role}) berhasil dibuat.", "success")
    except sqlite3.IntegrityError:
        flash("Username sudah digunakan.", "danger")
    return redirect(url_for("admin_panel"))


@app.route("/admin/registrations")
@admin_required
def registrations():
    rows = db().execute(
        """SELECT users.username, events.title, registrations.registered_at
           FROM registrations
           JOIN users ON users.id=registrations.user_id
           JOIN events ON events.id=registrations.event_id
           ORDER BY registrations.registered_at DESC"""
    ).fetchall()
    return render_template("registrations.html", rows=rows)


@app.errorhandler(403)
def denied(e):
    return (
        render_template(
            "error.html",
            code=403,
            message="Akses ditolak. Halaman atau aksi ini tidak diizinkan untuk role Anda.",
        ),
        403,
    )


@app.errorhandler(404)
def missing(e):
    return render_template("error.html", code=404, message="Halaman atau data tidak ditemukan."), 404


@app.errorhandler(400)
def bad(e):
    return (
        render_template(
            "error.html",
            code=400,
            message=getattr(e, "description", "Permintaan tidak valid."),
        ),
        400,
    )
