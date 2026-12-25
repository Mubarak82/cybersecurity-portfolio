# SSH authentication log triage

A local Python detector reports a successful password sign-in when at least three failures for the same account and source IP preceded it within five minutes. The sample includes one matching sequence and one unrelated sign-in.

```sh
python3 ssh-auth-log-triage/triage.py ssh-auth-log-triage/sample.log
```

Expected output:

```text
Alerts: 1
2026-01-01T10:03:00+00:00 user=analyst source=198.51.100.44 prior_failures=3
```

## Analyst interpretation

Treat the event as a lead. Mistyped passwords or shared network egress can produce similar telemetry. Verify the sign-in with the account owner and compare its source and timing with expected access. If the sign-in is unexpected, follow the organization's incident response procedure and preserve relevant evidence.

The parser supports the ISO-8601 sample format with timezone and OpenSSH password messages. It is designed for one host per input and does not cover key-based events or distributed activity. Raise the threshold to four to verify the sample produces zero alerts.
