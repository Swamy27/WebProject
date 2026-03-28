import sqlite3
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_NAME = os.path.join(BASE_DIR, "data", "threat_intel.db")

def check():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("PRAGMA table_info(results)")
    cols = cursor.fetchall()
    for col in cols:
        print(col)
    
    print("\nData:")
    cursor.execute("SELECT * FROM results LIMIT 1")
    row = cursor.fetchone()
    if row:
        for i, val in enumerate(row):
            print(f"{cols[i][1]}: {val}")
    conn.close()

if __name__ == "__main__":
    check()
