import sys
import os

# Add project root to path
sys.path.append(os.getcwd())

from scoring.threat_score import calculate_threat_score
from storage.database import create_table, save_result, get_all_results, clear_history

def verify():
    print("--- Starting Verification ---")
    
    # 1. Verify Score Calculation Fix
    print("\n1. Testing Score Calculation...")
    try:
        score = calculate_threat_score("HIGH RISK")
        if score == 90:
            print("PASS: HIGH RISK -> 90")
        else:
            print(f"FAIL: HIGH RISK -> {score} (Expected 90)")
    except Exception as e:
        print(f"FAIL: Error in calculation: {e}")

    # 2. Verify Database Clear
    print("\n2. Testing Database Clear...")
    try:
        create_table()
        # Save a dummy result
        save_result("1.2.3.4", "TEST_LOW", 10)
        initial_count = len(get_all_results())
        print(f"Rows before clear: {initial_count}")
        
        # Clear
        clear_history()
        final_count = len(get_all_results())
        print(f"Rows after clear: {final_count}")
        
        if initial_count > 0 and final_count == 0:
            print("PASS: Database cleared successfully.")
        elif initial_count == 0:
            print("WARN: Database was already empty, cannot verify clear logic fully.")
        else:
            print("FAIL: Database not cleared.")
    except Exception as e:
        print(f"FAIL: Database error: {e}")

    print("\n--- Verification Complete ---")

if __name__ == "__main__":
    verify()
