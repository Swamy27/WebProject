import sqlite3
import os
from werkzeug.security import generate_password_hash

DB_PATH = "data/threat_intel.db"

def setup_default_user():
    if not os.path.exists(DB_PATH):
        print("Database not found.")
        return

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Check if table exists
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users';")
    if not cursor.fetchone():
        print("Users table not found. Make sure app.py ran correctly to create tables.")
        conn.close()
        return

    # Check if any users exist
    cursor.execute("SELECT COUNT(*) FROM users")
    count = cursor.fetchone()[0]
    
    if count == 0:
        username = "admin"
        password = "password123"
        pwd_hash = generate_password_hash(password)
        cursor.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)", 
                     (username, pwd_hash, "admin"))
        conn.commit()
        print(f"Created default user: {username} / {password}")
    else:
        cursor.execute("SELECT username FROM users")
        users = [r[0] for r in cursor.fetchall()]
        print(f"Existing users: {', '.join(users)}")
    
    conn.close()

if __name__ == "__main__":
    setup_default_user()
