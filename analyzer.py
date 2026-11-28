
from collections import defaultdict
import re

LOG_FILE = "sample.log"
THRESHOLD = 3

failed_attempts = defaultdict(int)
successful_logins = 0

with open(LOG_FILE, "r") as file:
    for line in file:

        if "Failed password" in line:
            match = re.search(
                r"from (\d+\.\d+\.\d+\.\d+)",
                line
            )

            if match:
                ip = match.group(1)
                failed_attempts[ip] += 1

        elif "Accepted password" in line:
            successful_logins += 1

print("\n=== Linux Login Log Analyzer ===")

print("Successful logins:", successful_logins)

print("\nFailed login attempts:")

for ip, count in failed_attempts.items():
    print(ip, ":", count)

print("\n=== Suspicious IP Addresses ===")

found = False

for ip, count in failed_attempts.items():
    if count >= THRESHOLD:
        print(ip, "has", count, "failed attempts")
        found = True

if not found:
    print("No suspicious activity detected")
