import sqlite3
import os

DB_PATH = "data/threat_intel.db"

def inspect_results_table():
    if not os.path.exists(DB_PATH):
        print("Database not found.")
        return

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    try:
        cursor.execute("PRAGMA table_info(results);")
        columns = cursor.fetchall()
        print("Columns in 'results' table:")
        for col in columns:
            print(f"- {col[1]} ({col[2]})")
    except Exception as e:
        print(f"Error inspecting table: {e}")
    finally:
        conn.close()

if __name__ == "__main__":
    inspect_results_table()
