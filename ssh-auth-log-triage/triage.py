"""Report SSH authentication failures surrounding a successful login."""

import argparse
import ipaddress
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

EVENT = re.compile(
    r"^(?P<time>\S+) \S+ sshd\[\d+\]: "
    r"(?P<result>Failed|Accepted) password for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\S+) port \d+ ssh2$"
)


def detect(lines, threshold, window):
    events = []
    for line in lines:
        match = EVENT.fullmatch(line.strip())
        if not match:
            continue
        try:
            timestamp = datetime.fromisoformat(match["time"].replace("Z", "+00:00"))
            if timestamp.tzinfo is None:
                continue
            address = str(ipaddress.ip_address(match["ip"]))
        except ValueError:
            continue
        events.append((timestamp, match["result"], match["user"], address))

    failures = defaultdict(deque)
    for timestamp, result, user, address in sorted(events, key=lambda event: event[0]):
        key = (user, address)
        recent = failures[key]
        while recent and timestamp - recent[0] > window:
            recent.popleft()
        if result == "Failed":
            recent.append(timestamp)
        else:
            if len(recent) >= threshold:
                yield timestamp, user, address, len(recent)
            failures.pop(key)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("--threshold", type=int, default=3)
    parser.add_argument("--window-minutes", type=int, default=5)
    args = parser.parse_args()
    if args.threshold < 1 or args.window_minutes < 1:
        parser.error("threshold and window must be positive")
    with args.log.open(encoding="utf-8") as log:
        alerts = list(detect(log, args.threshold, timedelta(minutes=args.window_minutes)))
    print(f"Alerts: {len(alerts)}")
    for timestamp, user, address, count in alerts:
        print(f"{timestamp.isoformat()} user={user} source={address} prior_failures={count}")
