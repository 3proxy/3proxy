"""dnspr: the question of a query is its name, type and class, and a query
cut short of any of them is refused (GHSA-7775-g8j9-3c52)."""

import select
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


def ask(port, payload, wait=2.0):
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


def answered(port, payload, upto=None, tries=3):
    """The reply to a query, if it carries what was sent of it up to upto,
    the end of the query by default, as it was: the header is the server's
    to change. Asked again while nothing comes: a datagram is lost, or
    late, at times."""
    upto = len(payload) if upto is None else upto
    for _ in range(tries):
        reply = ask(port, payload)
        if reply is not None and reply[12:upto] == payload[12:upto]:
            return reply
    return None


def send(port, payload):
    """Send a datagram from a socket left open for an answer to it."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.sendto(payload, ("127.0.0.1", port))
    return sock


def answered_ever(socks, wait=2.0):
    """The sockets an answer came to within wait."""
    deadline = time.time() + wait
    got = []
    while socks and time.time() < deadline:
        ready = select.select(socks, [], [], deadline - time.time())[0]
        got += ready
        socks = [sock for sock in socks if sock not in ready]
    return got


def logged(server, code):
    """The lines of the server's log a connection ended with."""
    return [line for line in server.output().splitlines() if f" {code} " in line]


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
    ready = True
    for at in (port, fake):
        deadline = time.time() + 10
        while time.time() < deadline and ask(at, whole) is None:
            time.sleep(0.05)
        ready = ready and time.time() < deadline
    t.eq(True, ready, "both services answer")
    if not ready:
        return

    # --- the question ends with the datagram, or before it --------------------
    reply = answered(port, whole)
    t.eq(True, reply is not None, "a query is answered with its question as it was sent")
    t.eq(len(whole) + 16, len(reply) if reply else 0, "and one record, no byte more")
    after = query(name, b"\x00\x01\x00\x01" + b"\x00" * 8)
    t.eq(True, answered(port, after, len(whole)) is not None, "and with whatever follows the question")

    # --- cut short of its class, of its type, of both ---------------------------
    # A refused query is sent from a socket left open for an answer, and one
    # wait is had for them all at the end.
    kept = [send(port, query(name, cut)) for cut in (b"\x00\x01\x00", b"\x00\x01", b"\x00", b"")]

    # --- whatever the datagram before left in the buffer: none of it leaves -----
    # asked of the service answering every name, so that a query cut short
    # would be answered from here too
    for size in (18, 64, 200):
        prime = bytearray(b"\x41" * (size + 40))
        prime[4] = 0x02         # two questions: read, then dropped
        prime[size] = 0xAA
        refused = len(logged(server, "00816"))
        send(fake, bytes(prime)).close()
        # the datagram before is through and its buffer given back
        deadline = time.time() + 5
        while time.time() < deadline and len(logged(server, "00816")) <= refused:
            time.sleep(0.05)
        time.sleep(0.05)
        # size bytes, one of the class short: the byte past the query is the
        # one the datagram before had at that place
        kept.append(send(fake, query(name_of(size - 15), b"\x00\x01\x00")))

    # --- a name with no end inside the datagram ----------------------------------
    kept.append(send(port, query(b"\x3f" + b"a" * 10)))

    # --- the root name: the empty name, its byte left as it is --------------------
    t.eq(True, answered(fake, query(b"\x00")) is not None, "a query for the root name is answered")

    got = answered_ever(kept)
    for sock in kept:
        sock.close()
    t.eq([], got, "a query cut short of its type or class is not answered, nor one with a name running past the datagram")

    # --- each refusal is logged ----------------------------------------------------
    deadline = time.time() + 5
    while time.time() < deadline and len(logged(server, "00817")) < 8:
        time.sleep(0.05)
    t.eq(8, len(logged(server, "00817")), "each refusal is logged as 817")
