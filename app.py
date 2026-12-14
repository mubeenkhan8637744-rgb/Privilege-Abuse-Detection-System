import csv
from io import StringIO, BytesIO

from flask import send_file

from reportlab.lib import colors
from reportlab.lib.pagesizes import landscape, A4
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle
from flask import (
    Flask, render_template, request,
    redirect, session, abort, url_for
)
import sqlite3
from werkzeug.security import (
    check_password_hash,
    generate_password_hash
)
from functools import wraps

app = Flask(__name__)
app.secret_key = "change-this-to-a-random-secret-key"

DATABASE = "privilege_abuse.db"


def get_db_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


# Role permission decorator
def role_required(*allowed_roles):

    def decorator(function):

        @wraps(function)
        def wrapper(*args, **kwargs):

            if "username" not in session:
                return redirect(url_for("login"))

            if session.get("role") not in allowed_roles:

                log_activity(
                    session["username"],
                    "Unauthorized access attempt: " + request.path,
                    "Blocked",
                    "High"
                )

                abort(403)

            return function(*args, **kwargs)

        return wrapper

    return decorator



def detect_risk(activity, status):

    activity_lower = activity.lower()

    # High Risk activities
    if status == "Blocked" or "unauthorized" in activity_lower:
        return "High"

    # Medium Risk activities
    suspicious_keywords = [
        "permission change",
        "privilege escalation",
        "bulk access",
        "mass access",
        "data export",
        "delete",
        "configuration change"
    ]

    for keyword in suspicious_keywords:
        if keyword in activity_lower:
            return "Medium"

    return "Low"


# Activity logging

def log_activity(username, activity, status, risk=None):

    if risk is None:
        risk = detect_risk(activity, status)

    conn = get_db_connection()

    ip_address = request.remote_addr

    conn.execute("""
        INSERT INTO activity_logs
        (username, activity, status, risk_level, ip_address)
        VALUES (?, ?, ?, ?, ?)
    """, (
        username,
        activity,
        status,
        risk,
        ip_address
    ))

    # Generate alert for High Risk activity
    if risk == "High":
        conn.execute("""
            INSERT INTO alerts
            (username, alert_message, risk_level)
            VALUES (?, ?, ?)
        """, (
            username,
            activity,
            risk
        ))

    conn.commit()
    conn.close()



@app.route("/")
def home():
    return render_template("index.html")


# Login
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_db_connection()

        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        conn.close()

        if user and check_password_hash(user["password"], password):

            session.clear()
            session["username"] = user["username"]
            session["role"] = user["role"]

            log_activity(
                username,
                "Successful Login",
                "Success",
                "Low"
            )

            return redirect(url_for("dashboard"))

        log_activity(
            username if username else "Unknown",
            "Failed Login Attempt",
            "Failed",
            "Medium"
        )

        return render_template(
            "login.html",
            error="Invalid username or password!"
        )

    return render_template("login.html")


# Dashboard
@app.route("/dashboard")
def dashboard():

    if "username" not in session:
        return redirect(url_for("login"))

    return render_template(
        "dashboard.html",
        username=session["username"],
        role=session["role"]
    )


# Admin-only user management
@app.route("/users", methods=["GET", "POST"])
@role_required("Admin")
def manage_users():

    conn = get_db_connection()
    message = ""

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "")

        allowed_roles = ["Admin", "Manager", "Employee"]

        if not username or len(username) < 3:
            message = "Username must contain at least 3 characters."

        elif len(password) < 8:
            message = "Password must contain at least 8 characters."

        elif role not in allowed_roles:
            message = "Invalid role selected."

        else:
            try:
                conn.execute("""
                    INSERT INTO users (username, password, role)
                    VALUES (?, ?, ?)
                """, (
                    username,
                    generate_password_hash(password),
                    role
                ))

                conn.commit()

                log_activity(
                    session["username"],
                    "Created user: " + username,
                    "Success",
                    "Low"
                )

                message = "User created successfully!"

            except sqlite3.IntegrityError:
                message = "This username already exists."

    users = conn.execute("""
        SELECT id, username, role, created_at
        FROM users
        ORDER BY id DESC
    """).fetchall()

    conn.close()

    return render_template(
        "admin_users.html",
        users=users,
        message=message
    )


# Admin and Manager can view all activity logs

@app.route("/activity-logs")
@role_required("Admin", "Manager")
def activity_logs():

    username = request.args.get("username", "").strip()
    risk = request.args.get("risk", "").strip()
    status = request.args.get("status", "").strip()

    conn = get_db_connection()

    query = "SELECT * FROM activity_logs WHERE 1=1"
    params = []

    if username:
        query += " AND username LIKE ?"
        params.append("%" + username + "%")

    if risk:
        query += " AND risk_level = ?"
        params.append(risk)

    if status:
        query += " AND status = ?"
        params.append(status)

    query += " ORDER BY id DESC"

    logs = conn.execute(query, params).fetchall()

    conn.close()

    return render_template(
        "activity_logs.html",
        logs=logs,
        username=username,
        risk=risk,
        status=status
    )



# Each user can view their own activity
@app.route("/my-activity")
def my_activity():

    if "username" not in session:
        return redirect(url_for("login"))

    conn = get_db_connection()

    logs = conn.execute("""
        SELECT * FROM activity_logs
        WHERE username = ?
        ORDER BY id DESC
    """, (session["username"],)).fetchall()

    conn.close()

    return render_template(
        "my_activity.html",
        logs=logs,
        username=session["username"]
    )


@app.route("/alerts")
@role_required("Admin")
def alerts():

    conn = get_db_connection()

    alerts_data = conn.execute("""
        SELECT * FROM alerts
        ORDER BY id DESC
    """).fetchall()

    conn.close()

    return render_template(
        "alerts.html",
        alerts=alerts_data
    )

@app.route("/dashboard-stats")
@role_required("Admin")
def dashboard_stats():

    conn = get_db_connection()

    total_users = conn.execute(
        "SELECT COUNT(*) FROM users"
    ).fetchone()[0]

    total_activities = conn.execute(
        "SELECT COUNT(*) FROM activity_logs"
    ).fetchone()[0]

    high_risk = conn.execute(
        "SELECT COUNT(*) FROM activity_logs WHERE risk_level = 'High'"
    ).fetchone()[0]

    total_alerts = conn.execute(
        "SELECT COUNT(*) FROM alerts"
    ).fetchone()[0]

    conn.close()

    return render_template(
        "dashboard_stats.html",
        total_users=total_users,
        total_activities=total_activities,
        high_risk=high_risk,
        total_alerts=total_alerts
    )


@app.route("/export-csv")
@role_required("Admin")
def export_csv():

    conn = get_db_connection()

    logs = conn.execute(
        "SELECT * FROM activity_logs ORDER BY id DESC"
    ).fetchall()

    conn.close()

    output = StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "ID", "Username", "Activity",
        "Status", "Risk Level", "IP Address", "Timestamp"
    ])

    for log in logs:
        writer.writerow([
            log["id"],
            log["username"],
            log["activity"],
            log["status"],
            log["risk_level"],
            log["ip_address"],
            log["timestamp"]
        ])

    memory_file = BytesIO()
    memory_file.write(output.getvalue().encode("utf-8-sig"))
    memory_file.seek(0)

    return send_file(
        memory_file,
        mimetype="text/csv",
        as_attachment=True,
        download_name="security_activity_report.csv"
    )


@app.route("/export-pdf")
@role_required("Admin")
def export_pdf():

    conn = get_db_connection()

    logs = conn.execute(
        "SELECT * FROM activity_logs ORDER BY id DESC"
    ).fetchall()

    conn.close()

    memory_file = BytesIO()

    pdf = SimpleDocTemplate(
        memory_file,
        pagesize=landscape(A4)
    )

    data = [[
        "ID", "Username", "Activity",
        "Status", "Risk", "IP Address", "Timestamp"
    ]]

    for log in logs:
        data.append([
            str(log["id"]),
            str(log["username"]),
            str(log["activity"]),
            str(log["status"]),
            str(log["risk_level"]),
            str(log["ip_address"]),
            str(log["timestamp"])
        ])

    table = Table(data, repeatRows=1)

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("PADDING", (0, 0), (-1, -1), 5),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    pdf.build([table])

    memory_file.seek(0)

    return send_file(
        memory_file,
        mimetype="application/pdf",
        as_attachment=True,
        download_name="security_activity_report.pdf"
    )


# Logout
@app.route("/logout")
def logout():

    if "username" in session:
        log_activity(
            session["username"],
            "User Logout",
            "Success",
            "Low"
        )

    session.clear()

    return redirect(url_for("login"))


# Unauthorized access page
@app.errorhandler(403)
def forbidden(error):
    return """
    <h1>403 - Access Forbidden</h1>
    <p>You do not have permission to access this page.</p>
    <a href="/dashboard">Return to Dashboard</a>
    """, 403


if __name__ == "__main__":
    app.run(debug=True)
