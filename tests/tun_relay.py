#!/usr/bin/env python3
"""Copy IPv4 between a tun device and an ethernet interface.

Craba rewrites packets on the tun. This process is only the other end of that
tun: it does not change addresses. Packets read from the tun are sent as
ethernet frames; frames whose IPv4 destination is the tun address are written
back into the tun.
"""

import fcntl
import os
import select
import socket
import struct
import sys

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000


def mac_bytes(text: str) -> bytes:
    return bytes(int(part, 16) for part in text.split(":"))


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for offset in range(0, len(data), 2):
        total += int.from_bytes(data[offset : offset + 2], "big")
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def complete_checksums(pkt: bytes) -> bytes:
    """Fill IPv4 and L4 checksums.

    Frames read from a veth can still carry a hardware offload checksum.
    The tun path has no offload, so the bytes have to be finished here.
    """
    if len(pkt) < 20 or pkt[0] >> 4 != 4:
        return pkt
    buf = bytearray(pkt)
    ihl = (buf[0] & 0x0F) * 4
    if ihl < 20 or len(buf) < ihl:
        return pkt
    buf[10:12] = b"\x00\x00"
    buf[10:12] = checksum(bytes(buf[:ihl])).to_bytes(2, "big")
    proto = buf[9]
    if proto == 1 and len(buf) >= ihl + 4:
        icmp = bytearray(buf[ihl:])
        icmp[2:4] = b"\x00\x00"
        icmp[2:4] = checksum(bytes(icmp)).to_bytes(2, "big")
        buf[ihl:] = icmp
    elif proto in (6, 17) and len(buf) >= ihl + 8:
        segment = bytearray(buf[ihl:])
        csum_at = 16 if proto == 6 else 6
        if len(segment) >= csum_at + 2:
            segment[csum_at : csum_at + 2] = b"\x00\x00"
            pseudo = bytes(buf[12:20]) + b"\x00" + bytes([proto]) + len(segment).to_bytes(2, "big")
            segment[csum_at : csum_at + 2] = checksum(pseudo + bytes(segment)).to_bytes(2, "big")
            buf[ihl:] = segment
    return bytes(buf)


def main() -> int:
    tun_name, veth, peer_mac, watch = sys.argv[1:5]
    fd = os.open("/dev/net/tun", os.O_RDWR)
    ifr = struct.pack("16sH", tun_name.encode()[:15], IFF_TUN | IFF_NO_PI)
    fcntl.ioctl(fd, TUNSETIFF, ifr)

    peer = mac_bytes(peer_mac)
    with open(f"/sys/class/net/{veth}/address") as handle:
        local = mac_bytes(handle.read().strip())
    watch_raw = socket.inet_aton(watch)

    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
    sock.bind((veth, 0))
    sock.setblocking(False)
    os.set_blocking(fd, False)
    print("relay-ready", flush=True)

    while True:
        readable, _, _ = select.select([fd, sock], [], [])
        if fd in readable:
            try:
                pkt = os.read(fd, 65535)
            except BlockingIOError:
                pkt = b""
            if len(pkt) >= 20 and pkt[0] >> 4 == 4:
                frame = peer + local + b"\x08\x00" + pkt
                sock.send(frame)
                print(
                    f"out {socket.inet_ntoa(pkt[12:16])} -> {socket.inet_ntoa(pkt[16:20])}",
                    flush=True,
                )
        if sock in readable:
            try:
                frame = sock.recv(65535)
            except BlockingIOError:
                continue
            if len(frame) < 34 or frame[12:14] != b"\x08\x00":
                continue
            pkt = frame[14:]
            if pkt[16:20] != watch_raw:
                continue
            os.write(fd, complete_checksums(pkt))
            print(
                f"in {socket.inet_ntoa(pkt[12:16])} -> {socket.inet_ntoa(pkt[16:20])}",
                flush=True,
            )


if __name__ == "__main__":
    raise SystemExit(main())
