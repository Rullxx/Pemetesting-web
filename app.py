from werkzeug.security import generate_password_hash, check_password_hash
from flask import Flask, request, jsonify, send_from_directory, session
import sqlite3
import os

app = Flask(__name__)

app.secret_key = os.environ.get("SECURETEST_SECRET_KEY") or os.urandom(32)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False
)

DATABASE = "database.db"


# =========================
# DATABASE
# =========================

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():

    conn = get_db()
    cursor = conn.cursor()

    # TABLE USERS
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            company TEXT,
            email TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        
    """)

      # Add role column if it does not exist yet
    cursor.execute("PRAGMA table_info(users)")
    user_columns = [column[1] for column in cursor.fetchall()]

    if "role" not in user_columns:
        cursor.execute("""
            ALTER TABLE users
            ADD COLUMN role TEXT NOT NULL DEFAULT 'client'
        """)

    # TABLE REQUESTS
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            project_name TEXT NOT NULL,
            service_type TEXT NOT NULL,
            target_type TEXT NOT NULL,
            description TEXT,
            schedule TEXT,
            status TEXT DEFAULT 'PENDING',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    conn.commit()
    conn.close()

    print("[+] Database initialized.")


# =========================
# HOME
# =========================

@app.route("/")
def home():
    return """
    <h1>SECURETEST</h1>
    <p>Backend is running.</p>
    <p>Authorized Security Testing Platform</p>
    """


# =========================
# REGISTER
# =========================

@app.route("/api/register", methods=["POST"])
def register():
    data = request.get_json(silent=True)

    if not data:
        return jsonify({
            "success": False,
            "message": "No data received."
        }), 400

    name = data.get("name", "").strip()
    company = data.get("company", "").strip()
    email = data.get("email", "").strip().lower()
    password = data.get("password", "")

    if not name or not email or not password:
        return jsonify({
            "success": False,
            "message": "Name, email, and password are required."
        }), 400

    if len(password) < 8 or len(password) > 128:
        return jsonify({
            "success": False,
            "message": "Password must be 8–128 characters."
        }), 400

    password_hash = generate_password_hash(password)

    conn = get_db()
    cursor = conn.cursor()

    try:
        cursor.execute("""
            INSERT INTO users
            (name, company, email, password)
            VALUES (?, ?, ?, ?)
        """, (
            name,
            company,
            email,
            password_hash
        ))

        conn.commit()
        user_id = cursor.lastrowid

        return jsonify({
            "success": True,
            "message": "Account created.",
            "user_id": user_id
        }), 201

    except sqlite3.IntegrityError:
        return jsonify({
            "success": False,
            "message": "Email already registered."
        }), 409

    finally:
        conn.close()
    


# =========================
# LOGIN
# =========================

@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(silent=True)

    if not data:
        return jsonify({
            "success": False,
            "message": "No data received."
        }), 400

    email = data.get("email", "").strip().lower()
    password = data.get("password", "")

    if not email or not password:
        return jsonify({
            "success": False,
            "message": "Email and password are required."
        }), 400

    conn = get_db()

    user = conn.execute("""
        SELECT id, name, company, email, password, role
        FROM users
        WHERE email = ?
    """, (email,)).fetchone()

    if not user:
        conn.close()
        return jsonify({
            "success": False,
            "message": "Invalid email or password."
        }), 401

    stored_password = user["password"]

    try:
        password_valid = check_password_hash(
            stored_password,
            password
        )
    except (ValueError, TypeError):
        password_valid = False

    # Migrasi akun lama yang masih menyimpan password plaintext.
    if not password_valid and stored_password == password:
        password_valid = True

        new_hash = generate_password_hash(password)

        conn.execute("""
            UPDATE users
            SET password = ?
            WHERE id = ?
        """, (new_hash, user["id"]))

        conn.commit()

    conn.close()

    if not password_valid:
        return jsonify({
            "success": False,
            "message": "Invalid email or password."
        }), 401

    session.clear()
    session["user_id"] = user["id"]
    session["role"] = user["role"]

    return jsonify({
        "success": True,
        "message": "Login successful.",
        "user": {
            "id": user["id"],
            "name": user["name"],
            "company": user["company"],
            "email": user["email"],
            "role": user["role"]
        }
    })
        


# =========================
# CREATE REQUEST
# =========================

@app.route("/api/me", methods=["GET"])
def me():

    user_id = session.get("user_id")

    if not user_id:
        return jsonify({
            "success": False,
            "message": "Not logged in."
        }), 401

    conn = get_db()

    user = conn.execute("""
        SELECT id, name, company, email
        FROM users
        WHERE id = ?
    """, (user_id,)).fetchone()

    conn.close()

    if not user:
        return jsonify({
            "success": False,
            "message": "User not found."
        }), 404

    return jsonify({
        "success": True,
        "user": {
            "id": user["id"],
            "name": user["name"],
            "company": user["company"],
            "email": user["email"]
        }
    })

@app.route("/api/logout", methods=["POST"])
def logout():

    session.clear()

    return jsonify({
        "success": True,
        "message": "Logout successful."
    })

@app.route("/api/requests", methods=["POST"])
def create_request():
    user_id = session.get("user_id")

    if not user_id:
        return jsonify({
            "success": False,
            "message": "Login required to submit an assessment request."
        }), 401

    data = request.get_json()

    if not data:
        return jsonify({
            "success": False,
            "message": "No data received."
        }), 400

    project_name = data.get("project_name")
    service_type = data.get("service_type")
    target_type = data.get("target_type")
    description = data.get("description")
    schedule = data.get("schedule")

    if not project_name or not service_type:
        return jsonify({
            "success": False,
            "message": "Required project data is missing."
        }), 400

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO requests
        (
            user_id,
            project_name,
            service_type,
            target_type,
            description,
            schedule
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        user_id,
        project_name,
        service_type,
        target_type,
        description,
        schedule
    ))

    conn.commit()
    conn.close()

    return jsonify({
        "success": True,
        "message": "Assessment request submitted successfully."
    }), 201
  
@app.route("/api/profile", methods=["GET"])
def profile():

    user_id = session.get("user_id")

    if not user_id:
        return jsonify({
            "success": False,
            "message": "Not logged in."
        }), 401

    conn = get_db()

    user = conn.execute("""
        SELECT id, name, company, email
        FROM users
        WHERE id = ?
    """, (user_id,)).fetchone()

    conn.close()

    if not user:
        return jsonify({
            "success": False,
            "message": "User not found."
        }), 404

    return jsonify({
        "success": True,
        "profile": {
            "id": user["id"],
            "name": user["name"],
            "company": user["company"],
            "email": user["email"]
        }
    })

  # =========================
# DASHBOARD STATISTICS
# =========================

@app.route("/api/dashboard/stats", methods=["GET"])
def dashboard_stats():
    user_id = session.get("user_id")

    if not user_id:
        return jsonify({
            "success": False,
            "message": "Not logged in."
        }), 401

    conn = get_db()

    stats = conn.execute("""
        SELECT
            COUNT(*) AS total_projects,

            SUM(
                CASE
                    WHEN UPPER(status) IN (
                        'PENDING',
                        'ACTIVE',
                        'IN_PROGRESS'
                    )
                    THEN 1 ELSE 0
                END
            ) AS active_projects,

            SUM(
                CASE
                    WHEN UPPER(status) = 'COMPLETED'
                    THEN 1 ELSE 0
                END
            ) AS completed_projects

        FROM requests
        WHERE user_id = ?
    """, (user_id,)).fetchone()

    conn.close()

    return jsonify({
        "success": True,
        "stats": {
            "total_projects": stats["total_projects"] or 0,
            "active_projects": stats["active_projects"] or 0,
            "completed_projects": stats["completed_projects"] or 0,
            "reports": 0
        }
    })

# =========================
# GET USER REQUESTS
# =========================

@app.route("/api/requests", methods=["GET"])
def get_requests():

    user_id = session.get("user_id")

    if not user_id:
        return jsonify({
            "success": False,
            "message": "Not logged in."
        }), 401

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT *
        FROM requests
        WHERE user_id = ?
        ORDER BY id DESC
    """, (user_id,))

    rows = cursor.fetchall()

    conn.close()

    requests = []

    for row in rows:

        requests.append({
            "id": row["id"],
            "project_name": row["project_name"],
            "service_type": row["service_type"],
            "target_type": row["target_type"],
            "description": row["description"],
            "schedule": row["schedule"],
            "status": row["status"],
            "created_at": row["created_at"]
        })

    return jsonify({
        "success": True,
        "requests": requests
    })


# =========================
# FRONTEND
# =========================

# DELETE USER REQUEST
# =========================

@app.route("/api/requests/<int:request_id>", methods=["DELETE"])
def delete_request(request_id):

    user_id = session.get("user_id")

    if not user_id:
        return jsonify({
            "success": False,
            "message": "Not logged in."
        }), 401

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        DELETE FROM requests
        WHERE id = ? AND user_id = ?
    """, (request_id, user_id))

    if cursor.rowcount == 0:
        conn.close()

        return jsonify({
            "success": False,
            "message": "Request not found."
        }), 404

    conn.commit()
    conn.close()

    return jsonify({
        "success": True,
        "message": "Request deleted successfully."
    })

@app.route("/<path:filename>")
def serve_frontend(filename):
    return send_from_directory(".", filename)


# =========================
# RUN SERVER
# =========================

if __name__ == "__main__":

    init_db()

    print("")
    print("================================")
    print("       SECURETEST SERVER")
    print("================================")
    print("Server: http://127.0.0.1:5000")
    print("Status: ONLINE")
    print("================================")
    print("")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
