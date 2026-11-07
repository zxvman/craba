#!/usr/bin/env python3
"""Hold a tun device open and answer one ICMP echo so craba's L3 NAT can be checked."""

import os
import select
import socket
import struct
import sys
import time

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += int.from_bytes(data[i : i + 2], "big")
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def main() -> int:
    name = sys.argv[1] if len(sys.argv) > 1 else "k-tun"
    expect_src = socket.inet_aton(sys.argv[2] if len(sys.argv) > 2 else "10.9.0.1")
    expect_dst = socket.inet_aton(sys.argv[3] if len(sys.argv) > 3 else "10.9.0.2")
    fd = os.open("/dev/net/tun", os.O_RDWR)
    ifr = struct.pack("16sH", name.encode()[:15], IFF_TUN | IFF_NO_PI)
    fcntl_ioctl = __import__("fcntl").ioctl
    fcntl_ioctl(fd, TUNSETIFF, ifr)
    sys.stdout.write("ready\n")
    sys.stdout.flush()

    deadline = time.monotonic() + 20
    pkt = b""
    while True:
        remain = deadline - time.monotonic()
        if remain <= 0:
            print("timeout", file=sys.stderr)
            return 1
        ready_fds, _, _ = select.select([fd], [], [], remain)
        if not ready_fds:
            print("timeout", file=sys.stderr)
            return 1
        pkt = os.read(fd, 65535)
        # Link-up can emit an IPv6 router solicitation. Keep the tun open.
        if len(pkt) < 20 or pkt[0] >> 4 != 4:
            continue
        break
    src, dst = pkt[12:16], pkt[16:20]
    if src != expect_src or dst != expect_dst:
        print(
            f"unexpected {socket.inet_ntoa(src)} -> {socket.inet_ntoa(dst)}",
            file=sys.stderr,
        )
        return 1
    if pkt[9] != 1 or pkt[20] != 8:
        print("not echo request", file=sys.stderr)
        return 1

    ihl = (pkt[0] & 0x0F) * 4
    icmp = bytearray(pkt[ihl:])
    icmp[0] = 0
    icmp[2:4] = b"\x00\x00"
    icmp[2:4] = checksum(bytes(icmp)).to_bytes(2, "big")
    ip = bytearray(pkt[:ihl])
    ip[12:16], ip[16:20] = dst, src
    ip[10:12] = b"\x00\x00"
    ip[10:12] = checksum(bytes(ip)).to_bytes(2, "big")
    os.write(fd, bytes(ip) + bytes(icmp))
    print("replied", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
