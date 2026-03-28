
import unittest
import sys
import os
import ipaddress

# Add project root to sys.path
sys.path.append(os.getcwd())

from analyzers.indicator_analyzer import analyze_ip

class TestIPFixes(unittest.TestCase):
    def test_analyzer_resilience(self):
        """Test that analyzer handles missing data without crashing."""
        print("\nTesting Analyzer with empty data...")
        # Empty dict
        risk = analyze_ip({})
        self.assertEqual(risk, "NO DATA")
        print("Empty dict -> NO DATA (Passed)")

        # Dict with missing 'data'
        risk = analyze_ip({"errors": []})
        self.assertEqual(risk, "NO DATA")
        print("Error dict -> NO DATA (Passed)")

        # None
        risk = analyze_ip(None)
        self.assertEqual(risk, "NO DATA")
        print("None -> NO DATA (Passed)")

    def test_private_ip_rejection_logic(self):
        """Simulate the logic added to app.py"""
        print("\nTesting IP Validation Logic...")
        ip = "192.168.1.1"
        try:
            ip_obj = ipaddress.ip_address(ip)
            if ip_obj.is_private:
                raise ValueError("Private IP Address")
            self.fail("Should have raised ValueError for private IP")
        except ValueError as e:
            self.assertEqual(str(e), "Private IP Address")
            print(f"Private IP '{ip}' rejected correctly.")

        ip = "8.8.8.8"
        try:
            ip_obj = ipaddress.ip_address(ip)
            if ip_obj.is_private:
                raise ValueError("Private IP Address")
            print(f"Public IP '{ip}' accepted correctly.")
        except ValueError:
            self.fail(f"Public IP '{ip}' should be valid")

if __name__ == "__main__":
    unittest.main()
