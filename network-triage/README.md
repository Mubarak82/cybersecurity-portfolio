# Network incident triage

**Scenario.** A user reports that a portal fails by name. A separate diagnostic connects directly to a known server IP. Determine what the capture supports.

1. Generate the capture from the repository root with `python3 network-triage/build_capture.py`.
2. Open `dns-timeout.pcap` in Wireshark.
3. Apply `dns` and record the client, resolver, query name, and whether a reply appears.
4. Apply `tcp.port == 443` and identify the SYN, SYN-ACK, and ACK.
5. Read the [incident write-up](incident.md) after completing your analysis.

The generator writes a local file using documentation-range IPs. It sends no packets.
