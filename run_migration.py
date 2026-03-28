import sqlite3
import os

DB_PATH = "data/threat_intel.db"

def migrate_db():
    if not os.path.exists(DB_PATH):
        print("Database not found.")
        return

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    print("Starting migration...")
    
    # Check current columns
    cursor.execute("PRAGMA table_info(results);")
    columns = [col[1] for col in cursor.fetchall()]
    print(f"Current columns: {columns}")
    
    required_columns = [
        ("user_id", "INTEGER"),
        ("risk_level", "TEXT"),
        ("threat_score", "INTEGER"),
        ("scan_timestamp", "DATETIME DEFAULT CURRENT_TIMESTAMP")
    ]
    
    for col_name, col_type in required_columns:
        if col_name not in columns:
            print(f"Adding column: {col_name}...")
            try:
                cursor.execute(f"ALTER TABLE results ADD COLUMN {col_name} {col_type}")
                print(f"Successfully added {col_name}.")
            except Exception as e:
                print(f"Failed to add {col_name}: {e}")
        else:
            print(f"Column {col_name} already exists.")
            
    conn.commit()
    conn.close()
    print("Migration complete.")

if __name__ == "__main__":
    migrate_db()
