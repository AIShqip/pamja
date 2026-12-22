"""
Pamja - Video platform for Albanian communities.
First version: auth, private groups (communities), video upload & sharing.
"""
import os
import sqlite3
import uuid
from datetime import datetime
from functools import wraps

from flask import (
    Flask, abort, flash, g, redirect, render_template, request,
    session, url_for, send_from_directory, current_app,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "pamja.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")

ALLOWED_VIDEO_EXT = {"mp4", "webm", "ogg", "mov", "mkv", "avi"}
MAX_CONTENT_MB = 512

app = Flask(__name__)
app.secret_key = os.environ.get("PAMJA_SECRET", "pamja-dev-secret-change-me")
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_MB * 1024 * 1024
app.config["UPLOAD_DIR"] = UPLOAD_DIR

# ---------------------------------------------------------------- database

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            is_admin INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS groups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            slug TEXT UNIQUE NOT NULL,
            description TEXT DEFAULT '',
            group_type TEXT NOT NULL DEFAULT 'community',
            is_private INTEGER NOT NULL DEFAULT 1,
            owner_id INTEGER NOT NULL REFERENCES users(id),
            join_code TEXT UNIQUE,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS group_members (
            group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            role TEXT NOT NULL DEFAULT 'member',  -- owner | teacher | member
            joined_at TEXT NOT NULL,
            PRIMARY KEY (group_id, user_id)
        );

        CREATE TABLE IF NOT EXISTS videos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
            uploader_id INTEGER NOT NULL REFERENCES users(id),
            title TEXT NOT NULL,
            description TEXT DEFAULT '',
            filename TEXT NOT NULL,
            original_name TEXT DEFAULT '',
            status TEXT NOT NULL DEFAULT 'pending',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            video_id INTEGER NOT NULL REFERENCES videos(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL REFERENCES users(id),
            body TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS views (
            video_id INTEGER NOT NULL REFERENCES videos(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL REFERENCES users(id),
            PRIMARY KEY (video_id, user_id)
        );

        CREATE TABLE IF NOT EXISTS join_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            message TEXT DEFAULT '',
            status TEXT NOT NULL DEFAULT 'pending',  -- pending | approved | rejected
            created_at TEXT NOT NULL,
            UNIQUE (group_id, user_id)
        );

        CREATE TABLE IF NOT EXISTS interests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            slug TEXT UNIQUE NOT NULL,
            description TEXT DEFAULT '',
            icon TEXT DEFAULT '🎯',
            created_by INTEGER NOT NULL REFERENCES users(id),
            created_at TEXT NOT NULL
        );
        """
    )
    # Migration: add is_moderator column if missing
    cols = [r[1] for r in db.execute("PRAGMA table_info(users)").fetchall()]
    if "is_moderator" not in cols:
        db.execute("ALTER TABLE users ADD COLUMN is_moderator INTEGER NOT NULL DEFAULT 0")
    # Migration: add status and reject_reason columns to videos if missing
    vcols = [r[1] for r in db.execute("PRAGMA table_info(videos)").fetchall()]
    if "status" not in vcols:
        db.execute("ALTER TABLE videos ADD COLUMN status TEXT NOT NULL DEFAULT 'pending'")
    if "reject_reason" not in vcols:
        db.execute("ALTER TABLE videos ADD COLUMN reject_reason TEXT DEFAULT ''")
    # Migration: mirror backing rows in groups for interests created before the
    # mirror scheme, so FKs (group_members.group_id, videos.group_id -> groups.id)
    # resolve for interest ids. Skipped when id or slug would collide. The
    # try/except makes it safe when several gunicorn workers boot at once.
    try:
        db.execute(
            """
            INSERT INTO groups (id, name, slug, description, group_type, is_private, owner_id, join_code, created_at)
            SELECT i.id, i.name, i.slug, i.description, 'community', 1, i.created_by, NULL, i.created_at
            FROM interests i
            WHERE NOT EXISTS (SELECT 1 FROM groups g WHERE g.id = i.id OR g.slug = i.slug)
            """
        )
    except sqlite3.IntegrityError:
        pass
    db.commit()
    db.close()


# ---------------------------------------------------------------- helpers

def current_user():
    uid = session.get("user_id")
    if uid is None:
        return None
    return get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()


@app.context_processor
def inject_user():
    return {"current_user": current_user() if session.get("user_id") else None}


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            flash("Ju lutem hyni fillimisht.", "error")
            return redirect(url_for("login", next=request.path))
        return fn(*args, **kwargs)
    return wrapper


def get_group_or_404(slug):
    group = get_db().execute("SELECT * FROM groups WHERE slug = ?", (slug,)).fetchone()
    if group is None:
        abort(404)
    return group


def membership(db, group_id, user_id):
    return db.execute(
        "SELECT * FROM group_members WHERE group_id = ? AND user_id = ?",
        (group_id, user_id),
    ).fetchone()


def require_member(slug, roles=None):
    """Returns (group, membership_row). Aborts if not a member or role not allowed."""
    group = get_group_or_404(slug)
    user = current_user()
    if user is None:
        flash("Ju lutem hyni fillimisht.", "error")
        return redirect(url_for("login", next=request.path))
    m = membership(get_db(), group["id"], user["id"])
    if m is None:
        # Show request access page instead of 403
        return render_template("request_access.html", group=group)
    # All members are now equal - no role-based restrictions
    return group, m


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_VIDEO_EXT


def moderator_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if user is None:
            flash("Ju lutem hyni fillimisht.", "error")
            return redirect(url_for("login", next=request.path))
        if not user["is_moderator"]:
            abort(403)
        return fn(*args, **kwargs)
    return wrapper


def now():
    return datetime.utcnow().isoformat(timespec="seconds")


def make_slug(name, db):
    base = "".join(c if c.isalnum() else "-" for c in name.lower()).strip("-")
    base = base or "group"
    slug = base
    i = 2
    while db.execute("SELECT 1 FROM groups WHERE slug = ?", (slug,)).fetchone():
        slug = f"{base}-{i}"
        i += 1
    return slug


def make_join_code(db):
    while True:
        code = uuid.uuid4().hex[:8].upper()
        if not db.execute("SELECT 1 FROM groups WHERE join_code = ?", (code,)).fetchone():
            return code


# ---------------------------------------------------------------- auth

@app.route("/register", methods=["GET", "POST"])
def register():
    if session.get("user_id"):
        return redirect(url_for("index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        full_name = request.form.get("full_name", "").strip()
        password = request.form.get("password", "")
        password2 = request.form.get("password2", "")
        error = None
        if not username or not full_name or not password:
            error = "Të gjitha fushat janë të detyrueshme."
        elif len(password) < 6:
            error = "Fjalëkalimi duhet të ketë të paktën 6 karaktere."
        elif password != password2:
            error = "Fjalëkalimet nuk përputhen."
        else:
            db = get_db()
            if db.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
                error = "Ky emër përdoruesi është tashmë i zënë."
            else:
                db.execute(
                    "INSERT INTO users (username, full_name, password_hash, created_at) VALUES (?,?,?,?)",
                    (username, full_name, generate_password_hash(password), now()),
                )
                db.commit()
                user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
                session["user_id"] = user["id"]
                flash(f"Mirë se vini në Pamja, {full_name}!", "success")
                return redirect(url_for("index"))
        flash(error, "error")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user_id"):
        return redirect(url_for("index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        user = get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["id"]
            flash(f"Mirë se u ktheve, {user['full_name']}!", "success")
            return redirect(request.args.get("next") or url_for("index"))
        flash("Emri i përdoruesit ose fjalëkalimi është i gabuar.", "error")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("Ju jeni dalë nga llogaria.", "success")
    return redirect(url_for("index"))


# ---------------------------------------------------------------- public pages

@app.route("/")
def index():
    db = get_db()
    groups = db.execute(
        """
        SELECT g.*, u.full_name AS owner_name,
               (SELECT COUNT(*) FROM group_members m WHERE m.group_id = g.id) AS member_count,
               (SELECT COUNT(*) FROM videos v WHERE v.group_id = g.id) AS video_count
        FROM groups g JOIN users u ON u.id = g.owner_id
        ORDER BY g.created_at DESC
        """
    ).fetchall()
    interests = db.execute(
        """
        SELECT i.*, u.full_name AS creator_name,
               (SELECT COUNT(*) FROM group_members m WHERE m.group_id = i.id) AS member_count,
               (SELECT COUNT(*) FROM videos v WHERE v.group_id = i.id) AS video_count
        FROM interests i JOIN users u ON u.id = i.created_by
        ORDER BY i.name ASC
        """
    ).fetchall()
    return render_template("index.html", groups=groups, interests=interests)


@app.route("/explore")
def explore():
    """Public groups the user can browse (if any) + join by code."""
    db = get_db()
    user = current_user()
    if user is None:
        return redirect(url_for("login", next=url_for("explore")))
    joined_ids = {
        r["group_id"] for r in db.execute(
            "SELECT group_id FROM group_members WHERE user_id = ?", (user["id"],)
        )
    }
    public_groups = [
        g for g in db.execute(
            """
            SELECT g.*, u.full_name AS owner_name,
                   (SELECT COUNT(*) FROM group_members m WHERE m.group_id = g.id) AS member_count
            FROM groups g JOIN users u ON u.id = g.owner_id
            WHERE g.is_private = 0
            """
        ).fetchall()
        if g["id"] not in joined_ids
    ]
    return render_template("explore.html", public_groups=public_groups)


@app.route("/join", methods=["POST"])
@login_required
def join_by_code():
    code = request.form.get("join_code", "").strip().upper()
    db = get_db()
    group = db.execute("SELECT * FROM groups WHERE join_code = ?", (code,)).fetchone()
    if group is None:
        flash("Kodi i ftesës nuk është i vlefshëm.", "error")
        return redirect(url_for("explore"))
    user = current_user()
    if membership(db, group["id"], user["id"]):
        flash(f"Ju jeni tashmë anëtar i {group['name']}.", "info")
        return redirect(url_for("group_view", slug=group["slug"]))
    existing = db.execute(
        "SELECT * FROM join_requests WHERE group_id = ? AND user_id = ?",
        (group["id"], user["id"]),
    ).fetchone()
    if existing and existing["status"] == "pending":
        flash(f"Kërkesa juaj për t'u bashkuar me {group['name']} është në pritje miratimi.", "info")
    elif existing and existing["status"] == "rejected":
        db.execute(
            "UPDATE join_requests SET status = 'pending', created_at = ? WHERE id = ?",
            (now(), existing["id"]),
        )
        db.commit()
        flash(f"Kërkesa juaj u dërgua sërish për {group['name']}.", "success")
    else:
        db.execute(
            "INSERT INTO join_requests (group_id, user_id, status, created_at) VALUES (?,?,'pending',?)",
            (group["id"], user["id"], now()),
        )
        db.commit()
        flash(f"Kërkesa juaj për t'u bashkuar me {group['name']} u dërgua. Pronari do ta miratojë atë.", "success")
    return redirect(url_for("group_view", slug=group["slug"]))


@app.route("/g/<slug>/requests")
@login_required
def group_requests(slug):
    """Pending join requests — visible to all members."""
    result = require_member(slug)
    if isinstance(result, str):
        return result
    group, m = result
    db = get_db()
    requests = db.execute(
        """
        SELECT r.*, u.full_name, u.username
        FROM join_requests r JOIN users u ON u.id = r.user_id
        WHERE r.group_id = ? AND r.status = 'pending'
        ORDER BY r.created_at ASC
        """,
        (group["id"],),
    ).fetchall()
    return render_template("requests.html", group=group, membership=m, requests=requests)


@app.route("/g/<slug>/requests/<int:req_id>/<action>", methods=["POST"])
@login_required
def review_request(slug, req_id, action):
    result = require_member(slug)
    if isinstance(result, str):
        return result
    group, m = result
    if action not in ("approve", "reject"):
        abort(404)
    db = get_db()
    req = db.execute(
        "SELECT * FROM join_requests WHERE id = ? AND group_id = ? AND status = 'pending'",
        (req_id, group["id"]),
    ).fetchone()
    if req is None:
        flash("Kërkesa nuk u gjet ose është tashmë e përpunuar.", "error")
        return redirect(url_for("group_requests", slug=slug))
    applicant = db.execute("SELECT * FROM users WHERE id = ?", (req["user_id"],)).fetchone()
    if action == "approve":
        db.execute(
            "INSERT OR IGNORE INTO group_members (group_id, user_id, role, joined_at) VALUES (?,?,'member',?)",
            (group["id"], req["user_id"], now()),
        )
        db.execute("UPDATE join_requests SET status = 'approved' WHERE id = ?", (req_id,))
        flash(f"{applicant['full_name']} u pranua në {group['name']}.", "success")
    else:
        db.execute("UPDATE join_requests SET status = 'rejected' WHERE id = ?", (req_id,))
        flash(f"Kërkesa e {applicant['full_name']} u refuzua.", "success")
    db.commit()
    return redirect(url_for("group_requests", slug=slug))


@app.route("/g/<slug>/request-access", methods=["POST"])
@login_required
def request_access(slug):
    """Request access to a private group from the request access page."""
    group = get_group_or_404(slug)
    user = current_user()
    db = get_db()
    
    # Check if already a member
    if membership(db, group["id"], user["id"]):
        flash("Ju jeni tashmë anëtar i këtij grupi.", "info")
        return redirect(url_for("group_view", slug=slug))
    
    # Check for existing request
    existing = db.execute(
        "SELECT * FROM join_requests WHERE group_id = ? AND user_id = ?",
        (group["id"], user["id"]),
    ).fetchone()
    
    if existing and existing["status"] == "pending":
        flash("Kërkesa juaj është tashmë në pritje.", "info")
    elif existing and existing["status"] == "rejected":
        db.execute(
            "UPDATE join_requests SET status = 'pending', created_at = ? WHERE id = ?",
            (now(), existing["id"]),
        )
        db.commit()
        flash("Kërkesa juaj u dërgua sërish.", "success")
    else:
        db.execute(
            "INSERT INTO join_requests (group_id, user_id, status, created_at) VALUES (?,?,'pending',?)",
            (group["id"], user["id"], now()),
        )
        db.commit()
        flash("Kërkesa juaj u dërgua. Pronari i grupit do ta shqyrtojë atë.", "success")
    
    return redirect(url_for("group_view", slug=slug))


# ---------------------------------------------------------------- interests

@app.route("/interesat")
def interests():
    """Public page listing all interest groups managed by moderators."""
    db = get_db()
    items = db.execute(
        """
        SELECT i.*, u.full_name AS creator_name,
               (SELECT COUNT(*) FROM group_members m WHERE m.group_id = i.id) AS member_count,
               (SELECT COUNT(*) FROM videos v WHERE v.group_id = i.id) AS video_count
        FROM interests i JOIN users u ON u.id = i.created_by
        ORDER BY i.name ASC
        """
    ).fetchall()
    return render_template("interests.html", interests=items)


@app.route("/interesat/krijo", methods=["GET", "POST"])
@login_required
@moderator_required
def create_interest():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        description = request.form.get("description", "").strip()
        icon = request.form.get("icon", "🎯").strip() or "🎯"
        error = None
        if not name:
            error = "Emri është i detyrueshëm."
        else:
            db = get_db()
            if db.execute("SELECT 1 FROM interests WHERE name = ?", (name,)).fetchone():
                error = "Ky interes ekziston tashmë."
            else:
                base = "".join(c if c.isalnum() else "-" for c in name.lower()).strip("-") or "interes"
                slug, i = base, 2
                # avoid collisions in BOTH interests.slug and groups.slug (mirror row)
                while db.execute("SELECT 1 FROM interests WHERE slug = ?", (slug,)).fetchone() or \
                        db.execute("SELECT 1 FROM groups WHERE slug = ?", (slug,)).fetchone():
                    slug = f"{base}-{i}"
                    i += 1
                # Mirror backing row in groups: group_members.group_id and
                # videos.group_id have FKs to groups(id), so every interest
                # needs a groups row with the SAME id. is_private=1 keeps the
                # mirror out of /explore (which lists public groups only).
                cur = db.execute(
                    """INSERT INTO groups (name, slug, description, group_type, is_private, owner_id, join_code, created_at)
                       VALUES (?,?,?,?,1,?,NULL,?)""",
                    (name, slug, description, "community", current_user()["id"], now()),
                )
                mirror_id = cur.lastrowid
                db.execute(
                    "INSERT INTO interests (id, name, slug, description, icon, created_by, created_at) VALUES (?,?,?,?,?,?,?)",
                    (mirror_id, name, slug, description, icon, current_user()["id"], now()),
                )
                db.commit()
                flash(f"Interesi '{name}' u krijua!", "success")
                return redirect(url_for("interests"))
        flash(error, "error")
    return render_template("create_interest.html")


@app.route("/interesat/<int:interest_id>/fshi", methods=["POST"])
@login_required
@moderator_required
def delete_interest(interest_id):
    db = get_db()
    interest = db.execute("SELECT * FROM interests WHERE id = ?", (interest_id,)).fetchone()
    if interest is None:
        flash("Interesi nuk u gjet.", "error")
    else:
        db.execute("DELETE FROM interests WHERE id = ?", (interest_id,))
        # Drop the mirror group row; ON DELETE CASCADE removes group_members + videos.
        db.execute("DELETE FROM groups WHERE id = ?", (interest_id,))
        db.commit()
        flash(f"Interesi '{interest['name']}' u fshi.", "success")
    return redirect(url_for("interests"))


@app.route("/interesat/<int:interest_id>/aneto", methods=["POST"])
@login_required
def join_interest(interest_id):
    """Join an interest group — instant membership, no approval needed."""
    db = get_db()
    interest = db.execute("SELECT * FROM interests WHERE id = ?", (interest_id,)).fetchone()
    if interest is None:
        abort(404)
    user = current_user()
    if membership(db, interest_id, user["id"]):
        flash(f"Ju jeni tashmë anëtar i '{interest['name']}'.", "info")
    else:
        db.execute(
            "INSERT INTO group_members (group_id, user_id, role, joined_at) VALUES (?,?,'member',?)",
            (interest_id, user["id"], now()),
        )
        db.commit()
        flash(f"U bashkuat me '{interest['name']}'!", "success")
    return redirect(url_for("interests"))


# ---------------------------------------------------------------- group creation

@app.route("/groups/create", methods=["GET", "POST"])
@login_required
def create_group():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        description = request.form.get("description", "").strip()
        group_type = request.form.get("group_type", "community")
        is_private = request.form.get("is_private") == "on"
        if not name:
            flash("Emri i grupit është i detyrueshëm.", "error")
        else:
            db = get_db()
            user = current_user()
            slug = make_slug(name, db)
            join_code = make_join_code(db) if is_private else None
            cur = db.execute(
                """INSERT INTO groups (name, slug, description, group_type, is_private, owner_id, join_code, created_at)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (name, slug, description, group_type, 1 if is_private else 0, user["id"], join_code, now()),
            )
            db.execute(
                "INSERT INTO group_members (group_id, user_id, role, joined_at) VALUES (?,?,'owner',?)",
                (cur.lastrowid, user["id"], now()),
            )
            db.commit()
            flash(f"Grupi '{name}' u krijua!", "success")
            return redirect(url_for("group_view", slug=slug))
    return render_template("create_group.html")


# ---------------------------------------------------------------- group pages

@app.route("/g/<slug>")
def group_view(slug):
    db = get_db()
    # Check if this is an interest group
    interest = db.execute("SELECT * FROM interests WHERE slug = ?", (slug,)).fetchone()
    if interest:
        # Interest groups are fully open - no login required to view
        user = current_user()
        m = membership(db, interest["id"], user["id"]) if user else None
        # Create a group-like object for the template
        group = {
            "id": interest["id"],
            "name": interest["name"],
            "slug": interest["slug"],
            "description": interest["description"],
            "is_private": 0,  # Interest groups are public
            "owner_id": None,  # No owner for interest groups
            "join_code": None,
        }
        can_manage = False  # Interest groups are managed by moderators, not members
    else:
        # Regular group - requires login and membership
        if not session.get("user_id"):
            flash("Ju lutem hyni fillimisht.", "error")
            return redirect(url_for("login", next=request.path))
        result = require_member(slug)
        if isinstance(result, str):  # It's a rendered template
            return result
        group, m = result
        can_manage = True  # All members can manage (equal membership)
    videos = db.execute(
        """
        SELECT v.*, u.full_name AS uploader_name,
               (SELECT COUNT(*) FROM views w WHERE w.video_id = v.id) AS view_count,
               (SELECT COUNT(*) FROM comments c WHERE c.video_id = v.id) AS comment_count
        FROM videos v JOIN users u ON u.id = v.uploader_id
        WHERE v.group_id = ?
        ORDER BY v.created_at DESC
        """,
        (group["id"],),
    ).fetchall()
    members = db.execute(
        """
        SELECT u.id AS user_id, u.username, u.full_name, m.role, m.joined_at
        FROM group_members m JOIN users u ON u.id = m.user_id
        WHERE m.group_id = ?
        ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'teacher' THEN 1 ELSE 2 END, u.full_name
        """,
        (group["id"],),
    ).fetchall()
    pending_count = db.execute(
        "SELECT COUNT(*) FROM join_requests WHERE group_id = ? AND status = 'pending'",
        (group["id"],),
    ).fetchone()[0]
    return render_template(
        "group.html", group=group, membership=m, videos=videos, members=members,
        can_manage=can_manage, pending_count=pending_count,
    )


@app.route("/g/<slug>/members/add", methods=["POST"])
@login_required
def add_member(slug):
    result = require_member(slug)
    if isinstance(result, str):
        return result
    group, m = result
    db = get_db()
    username = request.form.get("username", "").strip().lower()
    role = request.form.get("role", "member")
    if role not in ("member", "teacher"):
        role = "member"
    if m["role"] != "owner" and role == "teacher":
        role = "member"  # only owners can grant teacher role
    user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if user is None:
        flash(f"Përdoruesi '{username}' nuk u gjet.", "error")
    elif membership(db, group["id"], user["id"]):
        flash(f"{user['full_name']} është tashmë anëtar.", "info")
    else:
        db.execute(
            "INSERT INTO group_members (group_id, user_id, role, joined_at) VALUES (?,?,?,?)",
            (group["id"], user["id"], role, now()),
        )
        db.commit()
        flash(f"{user['full_name']} u shtua në {group['name']}.", "success")
    return redirect(url_for("group_view", slug=slug))


@app.route("/g/<slug>/members/<int:user_id>/remove", methods=["POST"])
@login_required
def remove_member(slug, user_id):
    result = require_member(slug)
    if isinstance(result, str):
        return result
    group, m = result
    db = get_db()
    # All members can remove other members (equal membership)
    db.execute(
        "DELETE FROM group_members WHERE group_id = ? AND user_id = ?",
        (group["id"], user_id),
    )
    db.commit()
    flash("Anëtari u hoq.", "success")
    return redirect(url_for("group_view", slug=slug))


@app.route("/g/<slug>/leave", methods=["POST"])
@login_required
def leave_group(slug):
    result = require_member(slug)
    if isinstance(result, str):
        return result
    group, m = result
    # All members can leave (equal membership)
    db = get_db()
    db.execute(
        "DELETE FROM group_members WHERE group_id = ? AND user_id = ?",
        (group["id"], current_user()["id"]),
    )
    db.commit()
    flash(f"U larguat nga {group['name']}.", "success")
    return redirect(url_for("index"))


# ---------------------------------------------------------------- videos

@app.route("/g/<slug>/upload", methods=["POST"])
@login_required
def upload_video(slug):
    result = require_member(slug)
    if isinstance(result, str):
        return result
    group, m = result
    title = request.form.get("title", "").strip()
    description = request.form.get("description", "").strip()
    file = request.files.get("video")
    if not title:
        flash("Titulli i videos është i detyrueshëm.", "error")
        return redirect(url_for("group_view", slug=slug))
    if file is None or file.filename == "":
        flash("Ju lutem zgjidhni një skedar video.", "error")
        return redirect(url_for("group_view", slug=slug))
    if not allowed_file(file.filename):
        flash("Lloji i skedarit nuk supportohet. Të lejuara: mp4, webm, ogg, mov, mkv, avi.", "error")
        return redirect(url_for("group_view", slug=slug))
    ext = file.filename.rsplit(".", 1)[1].lower()
    stored_name = f"{uuid.uuid4().hex}.{ext}"
    os.makedirs(app.config["UPLOAD_DIR"], exist_ok=True)
    file.save(os.path.join(app.config["UPLOAD_DIR"], stored_name))
    db = get_db()
    db.execute(
        """INSERT INTO videos (group_id, uploader_id, title, description, filename, original_name, status, created_at)
           VALUES (?,?,?,?,?,?,?,?)""",
        (group["id"], current_user()["id"], title, description, stored_name, secure_filename(file.filename), 'pending', now()),
    )
    db.commit()
    flash("Video u ngarkua!", "success")
    return redirect(url_for("group_view", slug=slug))


@app.route("/watch/<int:video_id>")
def watch(video_id):
    db = get_db()
    video = db.execute(
        "SELECT v.*, u.full_name AS uploader_name, g.name AS group_name, g.slug AS group_slug, g.id AS gid "
        "FROM videos v JOIN users u ON u.id = v.uploader_id JOIN groups g ON g.id = v.group_id "
        "WHERE v.id = ?",
        (video_id,),
    ).fetchone()
    if video is None:
        abort(404)
    
    # Rejected videos: show the rejection reason to the uploader and moderators
    if video["status"] == "rejected":
        user = current_user()
        is_uploader = user and user["id"] == video["uploader_id"]
        if not (is_uploader or (user and user["is_moderator"])):
            abort(403)
        return render_template(
            "video_rejected.html", video=video,
            group_name=video["group_name"], group_slug=video["group_slug"],
        )
    
    # Check if this is an interest group (fully open)
    interest = db.execute("SELECT 1 FROM interests WHERE id = ?", (video["gid"],)).fetchone()
    if interest:
        # Interest groups are open to everyone
        m = membership(db, video["gid"], current_user()["id"]) if session.get("user_id") else None
    else:
        # Regular groups require membership
        if not session.get("user_id"):
            flash("Ju lutem hyni fillimisht.", "error")
            return redirect(url_for("login", next=request.path))
        m = membership(db, video["gid"], current_user()["id"])
        if m is None:
            abort(403)  # private group content
    # record view (only if logged in)
    if session.get("user_id"):
        db.execute("INSERT OR IGNORE INTO views (video_id, user_id) VALUES (?,?)", (video_id, current_user()["id"]))
        db.commit()
    comments = db.execute(
        """SELECT c.*, u.full_name AS user_name, u.username
           FROM comments c JOIN users u ON u.id = c.user_id
           WHERE c.video_id = ? ORDER BY c.created_at ASC""",
        (video_id,),
    ).fetchall()
    view_count = db.execute("SELECT COUNT(*) FROM views WHERE video_id = ?", (video_id,)).fetchone()[0]
    related = db.execute(
        """SELECT v.id, v.title, v.created_at, u.full_name AS uploader_name
           FROM videos v JOIN users u ON u.id = v.uploader_id
           WHERE v.group_id = ? AND v.id != ? ORDER BY v.created_at DESC LIMIT 6""",
        (video["gid"], video_id),
    ).fetchall()
    return render_template(
        "watch.html", video=video, comments=comments, view_count=view_count,
        membership=m, related=related,
    )


@app.route("/video/<int:video_id>/file")
def video_file(video_id):
    db = get_db()
    video = db.execute(
        "SELECT v.*, g.id AS gid FROM videos v JOIN groups g ON g.id = v.group_id WHERE v.id = ?",
        (video_id,),
    ).fetchone()
    if video is None:
        abort(404)
    
    # Check if video is approved
    if video["status"] != 'approved':
        abort(403)
    
    # Check if this is an interest group (fully open)
    interest = db.execute("SELECT 1 FROM interests WHERE id = ?", (video["gid"],)).fetchone()
    if interest:
        # Interest groups are open to everyone
        pass
    else:
        # Regular groups require membership
        if not session.get("user_id"):
            abort(403)
        if membership(db, video["gid"], current_user()["id"]) is None:
            abort(403)
    
    return send_from_directory(app.config["UPLOAD_DIR"], video["filename"])


@app.route("/video/<int:video_id>/delete", methods=["POST"])
@login_required
def delete_video(video_id):
    db = get_db()
    video = db.execute(
        "SELECT v.*, g.slug FROM videos v JOIN groups g ON g.id = v.group_id WHERE v.id = ?",
        (video_id,),
    ).fetchone()
    if video is None:
        abort(404)
    user = current_user()
    # Only moderators can delete videos
    if not user["is_moderator"]:
        flash("Vetëm moderatorët mund të fshijnë videot.", "error")
        return redirect(url_for("watch", video_id=video_id))
    path = os.path.join(app.config["UPLOAD_DIR"], video["filename"])
    if os.path.exists(path):
        os.remove(path)
    db.execute("DELETE FROM videos WHERE id = ?", (video_id,))
    db.commit()
    flash("Video u fshi.", "success")
    return redirect(url_for("moderator_dashboard"))


@app.route("/moderator")
@login_required
def moderator_dashboard():
    """Moderator dashboard for approving/rejecting videos."""
    user = current_user()
    if not user["is_moderator"]:
        abort(403)
    
    db = get_db()
    # Get all videos with group and uploader info
    videos = db.execute(
        """
        SELECT v.*, g.name as group_name, g.slug as group_slug, u.full_name as uploader_name,
               (SELECT COUNT(*) FROM views WHERE video_id = v.id) as view_count,
               (SELECT COUNT(*) FROM comments WHERE video_id = v.id) as comment_count
        FROM videos v
        JOIN groups g ON g.id = v.group_id
        JOIN users u ON u.id = v.uploader_id
        ORDER BY v.created_at DESC
        """
    ).fetchall()
    
    return render_template("moderator_dashboard.html", videos=videos)


@app.route("/video/<int:video_id>/approve", methods=["POST"])
@login_required
def approve_video(video_id):
    """Approve a video (moderator only)."""
    user = current_user()
    if not user["is_moderator"]:
        abort(403)
    
    db = get_db()
    video = db.execute("SELECT * FROM videos WHERE id = ?", (video_id,)).fetchone()
    if video is None:
        abort(404)
    
    db.execute("UPDATE videos SET status = 'approved', reject_reason = '' WHERE id = ?", (video_id,))
    db.commit()
    flash("Video u aprovua.", "success")
    return redirect(url_for("moderator_dashboard"))


@app.route("/video/<int:video_id>/reject", methods=["POST"])
@login_required
def reject_video(video_id):
    """Reject a video with a reason (moderator only)."""
    user = current_user()
    if not user["is_moderator"]:
        abort(403)
    
    db = get_db()
    video = db.execute("SELECT * FROM videos WHERE id = ?", (video_id,)).fetchone()
    if video is None:
        abort(404)
    
    reason = request.form.get("reason", "").strip()
    db.execute(
        "UPDATE videos SET status = 'rejected', reject_reason = ? WHERE id = ?",
        (reason, video_id),
    )
    db.commit()
    flash("Video u refuzua.", "success")
    return redirect(url_for("moderator_dashboard"))





@app.route("/video/<int:video_id>/comment", methods=["POST"])
@login_required
def add_comment(video_id):
    db = get_db()
    video = db.execute(
        "SELECT v.*, g.id AS gid, g.slug FROM videos v JOIN groups g ON g.id = v.group_id WHERE v.id = ?",
        (video_id,),
    ).fetchone()
    if video is None:
        abort(404)
    
    # Check if this is an interest group (fully open)
    interest = db.execute("SELECT 1 FROM interests WHERE id = ?", (video["gid"],)).fetchone()
    if interest:
        # Interest groups are open to everyone - no membership check needed
        pass
    else:
        # Regular groups require membership
        if membership(db, video["gid"], current_user()["id"]) is None:
            abort(403)
    body = request.form.get("body", "").strip()
    if body:
        db.execute(
            "INSERT INTO comments (video_id, user_id, body, created_at) VALUES (?,?,?,?)",
            (video_id, current_user()["id"], body, now()),
        )
        db.commit()
    return redirect(url_for("watch", video_id=video_id))


# ---------------------------------------------------------------- errors

@app.errorhandler(403)
def forbidden(e):
    return render_template("error.html", code=403,
                           message="Nuk keni akses në këtë përmbajtje. Ajo mund të jetë e një grupi privat."), 403


@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404, message="Faqja nuk u gjet."), 404


@app.errorhandler(413)
def too_large(e):
    flash(f"Skedari është shumë i madh. Madhësia maksimale është {MAX_CONTENT_MB} MB.", "error")
    return redirect(request.referrer or url_for("index"))


# ---------------------------------------------------------------- entry point

init_db()

if __name__ == "__main__":
    app.run(debug=True, port=5000)