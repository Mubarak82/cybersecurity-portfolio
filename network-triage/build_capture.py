"""Write an offline Ethernet PCAP for a synthetic DNS timeout incident."""

import argparse
import socket
import struct
from pathlib import Path

CLIENT = "192.0.2.10"
DNS = "192.0.2.53"
SERVER = "192.0.2.80"
CLIENT_MAC = bytes.fromhex("020000000010")
PEER_MAC = bytes.fromhex("020000000001")


def checksum(payload):
    """Return the Internet checksum over a byte string."""
    payload += bytes(len(payload) % 2)
    total = sum(struct.unpack(f"!{len(payload) // 2}H", payload))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ethernet_ipv4(source, destination, protocol, segment, inbound=False):
    src_ip = socket.inet_aton(source)
    dst_ip = socket.inet_aton(destination)
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), 0, 0x4000,
        64, protocol, 0, src_ip, dst_ip,
    )
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    macs = CLIENT_MAC + PEER_MAC if inbound else PEER_MAC + CLIENT_MAC
    return (macs + bytes.fromhex("0800") + header + segment).ljust(60, b"\x00")


def dns_query():
    question = b"\x06portal\x07example\x00" + struct.pack("!HH", 1, 1)
    message = struct.pack("!6H", 42, 0x0100, 1, 0, 0, 0) + question
    udp = struct.pack("!4H", 53000, 53, 8 + len(message), 0)
    return ethernet_ipv4(CLIENT, DNS, 17, udp + message)


def tcp_frame(source, destination, ports, seq, ack, flags, inbound=False):
    header = struct.pack("!HHIIBBHHH", *ports, seq, ack, 0x50, flags, 64240, 0, 0)
    pseudo = socket.inet_aton(source) + socket.inet_aton(destination)
    pseudo += struct.pack("!BBH", 0, 6, len(header))
    header = header[:16] + struct.pack("!H", checksum(pseudo + header)) + header[18:]
    return ethernet_ipv4(source, destination, 6, header, inbound)


def write_capture(path):
    frames = [
        (0, dns_query()),
        (1_000_000, dns_query()),
        (2_000_000, tcp_frame(CLIENT, SERVER, (54000, 443), 1000, 0, 0x02)),
        (2_050_000, tcp_frame(SERVER, CLIENT, (443, 54000), 2000, 1001, 0x12, True)),
        (2_051_000, tcp_frame(CLIENT, SERVER, (54000, 443), 1001, 2001, 0x10)),
    ]
    with path.open("wb") as capture:
        capture.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for offset, frame in frames:
            seconds, microseconds = divmod(offset, 1_000_000)
            capture.write(struct.pack("<IIII", 1_767_225_600 + seconds, microseconds, len(frame), len(frame)))
            capture.write(frame)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("dns-timeout.pcap"))
    args = parser.parse_args()
    write_capture(args.output)
    print(f"Wrote {args.output}")
