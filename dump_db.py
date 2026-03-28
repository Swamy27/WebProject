import sqlite3
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_NAME = os.path.join(BASE_DIR, "data", "threat_intel.db")

def dump_results():
    if not os.path.exists(DB_NAME):
        print(f"Database not found at {DB_NAME}")
        return
    
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT id, ip_address, country, latitude, longitude FROM results LIMIT 10")
    rows = cursor.fetchall()
    
    print(f"{'ID':<5} {'IP':<20} {'Country':<20} {'Lat':<10} {'Lon':<10}")
    print("-" * 70)
    for row in rows:
        print(f"{row[0]:<5} {row[1]:<20} {str(row[2]):<20} {str(row[3]):<10} {str(row[4]):<10}")
    
    conn.close()

if __name__ == "__main__":
    dump_results()
