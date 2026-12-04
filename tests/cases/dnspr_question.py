"""dnspr: the question of a query is its name, type and class, and a query
cut short of any of them is refused (GHSA-7775-g8j9-3c52)."""

import socket
import struct
import time


def query(name, tail=b"\x00\x01\x00\x01"):
    """A query for name, with so many bytes of its type and class."""
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + name + tail


def name_of(length):
    """A name of so many bytes on the wire, its terminating zero included."""
    out = b""
    left = length - 1
    while left:
        n = min(63, left - 1)
        if left - n - 1 == 1:
            n -= 1
        out += bytes([n]) + b"a" * n
        left -= n + 1
    return out + b"\x00"


def ask(port, payload, wait=0.4):
    """Send a datagram: the reply, or None if none comes within wait."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(wait)
    try:
        sock.sendto(payload, ("127.0.0.1", port))
        return sock.recvfrom(65536)[0]
    except OSError:
        return None
    finally:
        sock.close()


def answered(port, payload, upto=None):
    """The reply to a query, if it carries what was sent of it up to upto,
    the end of the query by default, as it was: the header is the server's
    to change."""
    reply = ask(port, payload)
    upto = len(payload) if upto is None else upto
    if reply is not None and reply[12:upto] == payload[12:upto]:
        return reply
    return None


def run(t):
    port = t.free_port()
    fake = t.free_port()
    server = t.start("dnspr_question", f"""
        log
        nserver 127.0.0.1
        nscache 1024
        nsrecord host.test 10.11.12.13
        auth iponly
        allow *
        dnspr -p{port}

        flush
        auth iponly
        allow *
        dnspr -p{fake} -F10.11.12.14
    """)
    name = b"\x04host\x04test\x00"
    whole = query(name)
    # a datagram sent before the service is up is lost: asked until answered
    deadline = time.time() + 10
    while time.time() < deadline and not (ask(port, whole, 0.2) and ask(fake, whole, 0.2)):
        time.sleep(0.05)
    t.eq(True, time.time() < deadline, "both services answer")
    if time.time() >= deadline:
        return

    # --- the question ends with the datagram, or before it --------------------
    reply = answered(port, whole)
    t.eq(True, reply is not None, "a query is answered with its question as it was sent")
    t.eq(len(whole) + 16, len(reply) if reply else 0, "and one record, no byte more")
    after = query(name, b"\x00\x01\x00\x01" + b"\x00" * 8)
    t.eq(True, answered(port, after, len(whole)) is not None, "and with whatever follows the question")

    # --- cut short of its class, of its type, of both ---------------------------
    refused = sum(ask(port, query(name, cut)) is None for cut in (b"\x00\x01\x00", b"\x00\x01", b"\x00", b""))
    t.eq(4, refused, "a query cut short of its type or class is not answered")

    # --- whatever the datagram before left in the buffer: none of it leaves -----
    # asked of the service answering every name, so that a query cut short
    # would be answered from here too
    for size in (18, 64, 200):
        prime = bytearray(b"\x41" * (size + 40))
        prime[4] = 0x02         # two questions: read, then dropped
        prime[size] = 0xAA
        ask(fake, bytes(prime), wait=0.1)
        time.sleep(0.05)
        # size bytes, one of the class short: the byte past the query is the
        # one the datagram before had at that place
        t.eq(None, ask(fake, query(name_of(size - 15), b"\x00\x01\x00")),
             f"a query of {size} bytes cut short is not answered")

    # --- a name with no end inside the datagram ----------------------------------
    t.eq(None, ask(port, query(b"\x3f" + b"a" * 10)), "a name running past the datagram is not answered")

    # --- the root name: the empty name, its byte left as it is --------------------
    t.eq(True, answered(fake, query(b"\x00")) is not None, "a query for the root name is answered")

    # --- each refusal is logged ----------------------------------------------------
    deadline = time.time() + 5
    lines = []
    while time.time() < deadline:
        lines = [line for line in server.output().splitlines() if " 00817 " in line]
        if len(lines) >= 8:
            break
        time.sleep(0.05)
    t.eq(8, len(lines), "each refusal is logged as 817")
