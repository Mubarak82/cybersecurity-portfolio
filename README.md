# Cybersecurity portfolio labs

Two reproducible projects focused on networking and SOC fundamentals. All sample data is synthetic.

| Project | Skills | Run |
|---|---|---|
| [Network incident triage](network-triage) | Packet captures, DNS, TCP, evidence-based diagnosis | `python3 network-triage/build_capture.py` |
| [SSH authentication log triage](ssh-auth-log-triage) | Python, authentication telemetry, alert triage | `python3 ssh-auth-log-triage/triage.py ssh-auth-log-triage/sample.log` |

Python 3.9+ is sufficient. Wireshark is optional for viewing the generated capture.
