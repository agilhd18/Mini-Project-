from flask import Flask, request, jsonify, send_from_directory, session, Response
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from datetime import date, datetime
import sqlite3
import re
import os
import csv
import io
import secrets

app = Flask(__name__)

# Keep the database beside this Python file.
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "events.db")

# Set these in PowerShell before running the app.
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD")

# For local development, a temporary key is generated if SECRET_KEY is not set.
# Set SECRET_KEY in PowerShell for a stable session key.
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False  # Local development uses http://127.0.0.1
)


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def create_database():
    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS registrations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL,
            phone TEXT NOT NULL,
            event TEXT NOT NULL,
            event_date TEXT NOT NULL,
            seats INTEGER NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Add created_at when opening an older database made by the first version.
    columns = [row["name"] for row in conn.execute(
        "PRAGMA table_info(registrations)"
    ).fetchall()]
    if "created_at" not in columns:
        conn.execute(
            "ALTER TABLE registrations ADD COLUMN created_at TEXT"
        )
        conn.execute(
            "UPDATE registrations SET created_at = CURRENT_TIMESTAMP "
            "WHERE created_at IS NULL"
        )

    conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL,
            event_date TEXT NOT NULL,
            image_url TEXT DEFAULT '',
            capacity INTEGER NOT NULL DEFAULT 100,
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS admins (
            username TEXT PRIMARY KEY,
            password_hash TEXT NOT NULL
        )
    """)

    # Add the original three events the first time the events table is empty.
    event_count = conn.execute(
        "SELECT COUNT(*) AS total FROM events"
    ).fetchone()["total"]

    if event_count == 0:
        starter_events = [
            (
                "Tech Conference",
                "Explore modern technology and innovation.",
                "2026-12-15",
                "https://images.unsplash.com/photo-1540575467063-178a50c2df87?w=600",
                100
            ),
            (
                "Music Festival",
                "Enjoy music and entertainment.",
                "2026-12-18",
                "https://images.unsplash.com/photo-1517457373958-b7bdd4587205?w=600",
                150
            ),
            (
                "College Fest",
                "Participate in exciting college activities.",
                "2026-12-22",
                "https://images.unsplash.com/photo-1511795409834-ef04bbd61622?w=600",
                200
            )
        ]
        conn.executemany("""
            INSERT INTO events (title, description, event_date, image_url, capacity)
            VALUES (?, ?, ?, ?, ?)
        """, starter_events)

    # Create/update the configured admin account using a password hash.
    if not ADMIN_USERNAME or not ADMIN_PASSWORD:
        conn.close()
        raise RuntimeError(
            "Set ADMIN_USERNAME and ADMIN_PASSWORD in PowerShell before "
            "starting the app. Example: $env:ADMIN_USERNAME='admin' and "
            "$env:ADMIN_PASSWORD='Choose-A-Strong-Password'"
        )

    if len(ADMIN_PASSWORD) < 10:
        conn.close()
        raise RuntimeError("ADMIN_PASSWORD must contain at least 10 characters.")

    conn.execute("""
        INSERT INTO admins (username, password_hash)
        VALUES (?, ?)
        ON CONFLICT(username) DO UPDATE SET
        password_hash = excluded.password_hash
    """, (ADMIN_USERNAME, generate_password_hash(ADMIN_PASSWORD)))

    conn.commit()
    conn.close()


def admin_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "admin_username" not in session:
            return jsonify({"message": "Please log in as admin."}), 401
        return function(*args, **kwargs)
    return wrapper


def csrf_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        token = request.headers.get("X-CSRF-Token", "")
        if not token or not secrets.compare_digest(
            token, session.get("csrf_token", "")
        ):
            return jsonify({"message": "Security token missing or invalid. Refresh and log in again."}), 403
        return function(*args, **kwargs)
    return wrapper


def clean_text(value):
    return value.strip() if isinstance(value, str) else ""


# -------------------- PUBLIC WEBSITE --------------------

@app.route("/")
def home():
    return send_from_directory(os.path.dirname(os.path.abspath(__file__)), "html1.html")


@app.route("/admin")
def admin_page():
    return send_from_directory(os.path.dirname(os.path.abspath(__file__)), "admin.html")


@app.route("/api/events", methods=["GET"])
def public_events():
    conn = get_db()
    rows = conn.execute("""
        SELECT id, title, description, event_date, image_url, capacity
        FROM events
        WHERE active = 1
        ORDER BY event_date
    """).fetchall()
    conn.close()
    return jsonify([dict(row) for row in rows])


@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}

    name = clean_text(data.get("name"))
    email = clean_text(data.get("email")).lower()
    phone = clean_text(data.get("phone"))
    event_title = clean_text(data.get("event"))
    event_date = clean_text(data.get("date"))

    try:
        seats = int(data.get("seats", 0))
        date.fromisoformat(event_date)
    except (ValueError, TypeError):
        return jsonify({"message": "Enter a valid date and seat count."}), 400

    if not all([name, email, phone, event_title]):
        return jsonify({"message": "All fields are required."}), 400
    if not re.fullmatch(r"[0-9]{10}", phone):
        return jsonify({"message": "Enter a valid 10-digit phone number."}), 400
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return jsonify({"message": "Enter a valid email address."}), 400
    if seats < 1 or seats > 10:
        return jsonify({"message": "Seats must be between 1 and 10."}), 400

    conn = get_db()
    event_row = conn.execute("""
        SELECT title, event_date, capacity
        FROM events
        WHERE title = ? AND active = 1
    """, (event_title,)).fetchone()

    if not event_row:
        conn.close()
        return jsonify({"message": "This event is not available."}), 400

    

    booked = conn.execute("""
        SELECT COALESCE(SUM(seats), 0) AS total
        FROM registrations
        WHERE event = ?
    """, (event_title,)).fetchone()["total"]

    if booked + seats > event_row["capacity"]:
        conn.close()
        return jsonify({"message": "Not enough seats are available."}), 400

    conn.execute("""
        INSERT INTO registrations
        (name, email, phone, event, event_date, seats, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        name, email, phone, event_title, event_date, seats,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))
    conn.commit()
    conn.close()

    return jsonify({"message": "Registration successful!"}), 201


# -------------------- ADMIN LOGIN / LOGOUT --------------------

@app.route("/api/admin/login", methods=["POST"])
def admin_login():
    data = request.get_json(silent=True) or {}
    username = clean_text(data.get("username"))
    password = data.get("password", "")

    conn = get_db()
    admin = conn.execute(
        "SELECT username, password_hash FROM admins WHERE username = ?",
        (username,)
    ).fetchone()
    conn.close()

    if not admin or not check_password_hash(admin["password_hash"], password):
        return jsonify({"message": "Incorrect username or password."}), 401

    session.clear()
    session["admin_username"] = admin["username"]
    session["csrf_token"] = secrets.token_urlsafe(32)

    return jsonify({
        "message": "Login successful.",
        "username": admin["username"],
        "csrf_token": session["csrf_token"]
    })


@app.route("/api/admin/status", methods=["GET"])
def admin_status():
    if "admin_username" not in session:
        return jsonify({"authenticated": False})

    return jsonify({
        "authenticated": True,
        "username": session["admin_username"],
        "csrf_token": session.get("csrf_token", "")
    })


@app.route("/api/admin/logout", methods=["POST"])
@admin_required
@csrf_required
def admin_logout():
    session.clear()
    return jsonify({"message": "Logged out successfully."})


# -------------------- ADMIN DASHBOARD DATA --------------------

@app.route("/api/admin/stats", methods=["GET"])
@admin_required
def admin_stats():
    conn = get_db()

    totals = conn.execute("""
        SELECT COUNT(*) AS registrations,
               COALESCE(SUM(seats), 0) AS seats
        FROM registrations
    """).fetchone()

    event_count = conn.execute(
        "SELECT COUNT(*) AS total FROM events WHERE active = 1"
    ).fetchone()["total"]

    breakdown = conn.execute("""
        SELECT event, COUNT(*) AS registrations,
               COALESCE(SUM(seats), 0) AS seats
        FROM registrations
        GROUP BY event
        ORDER BY registrations DESC
    """).fetchall()

    conn.close()
    return jsonify({
        "total_registrations": totals["registrations"],
        "total_seats": totals["seats"],
        "active_events": event_count,
        "event_breakdown": [dict(row) for row in breakdown]
    })


@app.route("/api/admin/registrations", methods=["GET"])
@admin_required
def admin_registrations():
    search = clean_text(request.args.get("search", ""))
    event_filter = clean_text(request.args.get("event", ""))

    sql = """
        SELECT id, name, email, phone, event, event_date, seats, created_at
        FROM registrations
        WHERE 1 = 1
    """
    params = []

    if search:
        like = f"%{search}%"
        sql += """
            AND (name LIKE ? OR email LIKE ? OR phone LIKE ? OR event LIKE ?)
        """
        params.extend([like, like, like, like])

    if event_filter:
        sql += " AND event = ?"
        params.append(event_filter)

    sql += " ORDER BY id DESC"

    conn = get_db()
    rows = conn.execute(sql, params).fetchall()
    conn.close()
    return jsonify([dict(row) for row in rows])


@app.route("/api/admin/registrations/<int:registration_id>", methods=["DELETE"])
@admin_required
@csrf_required
def delete_registration(registration_id):
    conn = get_db()
    cursor = conn.execute(
        "DELETE FROM registrations WHERE id = ?", (registration_id,)
    )
    conn.commit()
    conn.close()

    if cursor.rowcount == 0:
        return jsonify({"message": "Registration not found."}), 404
    return jsonify({"message": "Registration deleted."})


@app.route("/api/admin/export", methods=["GET"])
@admin_required
def export_registrations():
    conn = get_db()
    rows = conn.execute("""
        SELECT id, name, email, phone, event, event_date, seats, created_at
        FROM registrations
        ORDER BY id DESC
    """).fetchall()
    conn.close()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "ID", "Name", "Email", "Phone", "Event",
        "Event Date", "Seats", "Registered At"
    ])
    for row in rows:
        writer.writerow(list(row))

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=event_registrations.csv"}
    )


# -------------------- EVENT MANAGEMENT --------------------

@app.route("/api/admin/events", methods=["GET"])
@admin_required
def admin_events():
    conn = get_db()
    rows = conn.execute("""
        SELECT id, title, description, event_date, image_url, capacity, active
        FROM events
        ORDER BY event_date
    """).fetchall()
    conn.close()
    return jsonify([dict(row) for row in rows])


def validate_event_data(data):
    title = clean_text(data.get("title"))
    description = clean_text(data.get("description"))
    event_date = clean_text(data.get("event_date"))
    image_url = clean_text(data.get("image_url"))
    active = 1 if data.get("active", True) in [True, 1, "1", "true", "True"] else 0

    try:
        capacity = int(data.get("capacity", 0))
        date.fromisoformat(event_date)
    except (ValueError, TypeError):
        return None, "Enter a valid event date and capacity."

    if not title or not description:
        return None, "Event title and description are required."
    if len(title) > 100:
        return None, "Event title must be 100 characters or fewer."
    if capacity < 1 or capacity > 100000:
        return None, "Capacity must be between 1 and 100000."
    if image_url and not image_url.startswith(("https://", "http://")):
        return None, "Image URL must start with http:// or https://."

    return {
        "title": title,
        "description": description,
        "event_date": event_date,
        "image_url": image_url,
        "capacity": capacity,
        "active": active
    }, None


@app.route("/api/admin/events", methods=["POST"])
@admin_required
@csrf_required
def add_event():
    data, error = validate_event_data(request.get_json(silent=True) or {})
    if error:
        return jsonify({"message": error}), 400

    conn = get_db()
    try:
        conn.execute("""
            INSERT INTO events
            (title, description, event_date, image_url, capacity, active)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            data["title"], data["description"], data["event_date"],
            data["image_url"], data["capacity"], data["active"]
        ))
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({"message": "An event with that title already exists."}), 409

    conn.close()
    return jsonify({"message": "Event added successfully."}), 201


@app.route("/api/admin/events/<int:event_id>", methods=["PUT"])
@admin_required
@csrf_required
def update_event(event_id):
    data, error = validate_event_data(request.get_json(silent=True) or {})
    if error:
        return jsonify({"message": error}), 400

    conn = get_db()
    try:
        cursor = conn.execute("""
            UPDATE events
            SET title = ?, description = ?, event_date = ?,
                image_url = ?, capacity = ?, active = ?
            WHERE id = ?
        """, (
            data["title"], data["description"], data["event_date"],
            data["image_url"], data["capacity"], data["active"], event_id
        ))
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({"message": "An event with that title already exists."}), 409

    conn.close()
    if cursor.rowcount == 0:
        return jsonify({"message": "Event not found."}), 404
    return jsonify({"message": "Event updated successfully."})


@app.route("/api/admin/events/<int:event_id>", methods=["DELETE"])
@admin_required
@csrf_required
def delete_event(event_id):
    conn = get_db()
    cursor = conn.execute(
        "UPDATE events SET active = 0 WHERE id = ?", (event_id,)
    )
    conn.commit()
    conn.close()

    if cursor.rowcount == 0:
        return jsonify({"message": "Event not found."}), 404
    return jsonify({"message": "Event deactivated. Past registrations were kept."})


if __name__ == "__main__":
    create_database()
    app.run(host="127.0.0.1", port=5000, debug=False)
