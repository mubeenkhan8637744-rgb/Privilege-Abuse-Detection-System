
import sqlite3
from werkzeug.security import generate_password_hash

DATABASE = "privilege_abuse.db"


def create_database():
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    # Users table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Activity logs table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS activity_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            activity TEXT NOT NULL,
            status TEXT NOT NULL,
            risk_level TEXT DEFAULT 'Low',
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Alerts table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            alert_message TEXT NOT NULL,
            risk_level TEXT NOT NULL,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Demo users
    demo_users = [
        ("admin", generate_password_hash("Admin@123"), "Admin"),
        ("manager", generate_password_hash("Manager@123"), "Manager"),
        ("employee", generate_password_hash("Employee@123"), "Employee")
    ]

    cursor.executemany("""
        INSERT OR IGNORE INTO users (username, password, role)
        VALUES (?, ?, ?)
    """, demo_users)

    # Add IP address column to existing activity logs
    cursor.execute("PRAGMA table_info(activity_logs)")
    columns = [column[1] for column in cursor.fetchall()]

    if "ip_address" not in columns:
        cursor.execute("""
            ALTER TABLE activity_logs
            ADD COLUMN ip_address TEXT
        """)

    conn.commit()
    conn.close()

    print("Database created successfully!")
    print("Users, Activity Logs and Alerts tables are ready.")


if __name__ == "__main__":
    create_database()
