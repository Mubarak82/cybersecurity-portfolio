# Incident write-up

| Evidence | Observation |
|---|---|
| Frames 1–2 | Client 192.0.2.10 sends two queries for portal.example to resolver 192.0.2.53. No response appears in the capture. |
| Frames 3–5 | A separate connection to 192.0.2.80:443 completes the TCP three-way handshake. |

**Assessment.** The capture supports investigating the DNS path first. The TCP handshake shows reachability for that host and port during the capture. It provides no HTTP or TLS result.

**Next diagnostic.** Check whether the resolver received the queries and whether it sent replies. Compare with a capture at the resolver to distinguish missing requests, missing replies, and a capture visibility gap. Record the capture location and time window before assigning root cause.
