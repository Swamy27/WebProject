from collectors.feed_collector import get_live_threat_feed
import json

def test_feed():
    print("Fetching live threat feed...")
    feed = get_live_threat_feed()
    print(f"Results found: {len(feed)}")
    for item in feed[:5]:
        print(json.dumps(item, indent=2))

if __name__ == "__main__":
    test_feed()
