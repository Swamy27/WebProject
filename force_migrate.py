import sqlite3
import os

DB_PATH = "data/threat_intel.db"

def forceful_migrate():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Get current schema
    cursor.execute("PRAGMA table_info(results)")
    cols = [c[1] for c in cursor.fetchall()]
    print(f"Current columns: {cols}")
    
    if "scan_timestamp" not in cols:
        print("Adding scan_timestamp...")
        try:
            cursor.execute("ALTER TABLE results ADD COLUMN scan_timestamp DATETIME DEFAULT CURRENT_TIMESTAMP")
            conn.commit()
            print("Successfully added scan_timestamp")
        except Exception as e:
            print(f"Error adding scan_timestamp: {e}")
            if "duplicate column name" in str(e).lower():
                print("Wait, it says it's already there?")
    else:
        print("scan_timestamp already exists")

    conn.close()

if __name__ == "__main__":
    forceful_migrate()
