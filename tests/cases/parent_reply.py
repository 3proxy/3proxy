"""Replies of a SOCKS5 parent: read correctly whatever way they arrive, and
a relay address given as a name is used for a UDP association.

The parent is a stand-in of this case: it answers with an IPv4 address or
with a domain name (address type 3), in one write or in pieces with a pause
between them, and relays a UDP association from the address it names."""

import socket
import struct
import threading
import time


class Parent:
    """A SOCKS5 parent which decides how to write its replies.

    mode: how the reply to a request is written, see reply()."""

    def __init__(self):
        self.mode = "whole"
        self.lock = threading.Lock()
        self.sockets = []
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def close(self):
        for s in self.sockets:
            try:
                s.close()
            except OSError:
                pass
        self.listener.close()

    def keep(self, s):
        with self.lock:
            self.sockets.append(s)
        return s

    def accept(self):
        while True:
            try:
                c, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(self.keep(c),), daemon=True).start()

    @staticmethod
    def read(f, n):
        data = b""
        while len(data) < n:
            piece = f.read(n - len(data))
            if not piece:
                break
            data += piece
        return data

    def reply(self, c, atyp, port, pieces):
        """Write the reply to a successful request: head, then the address.

        pieces is how many bytes of the reply go into its first write; the
        rest follows after a pause, in one write unless the length byte of a
        name is to be apart, which is pieces == 5."""
        head = b"\x05\x00\x00"
        if atyp == 1:
            body = b"\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", port)
        else:
            body = b"\x03" + bytes([10]) + b"relay.test" + struct.pack("!H", port)
        whole = head + body
        cuts = {0: [], 2: [2], 3: [3], 4: [4], 5: [4, 5]}[pieces]
        at = 0
        for cut in cuts + [len(whole)]:
            if cut > at:
                c.sendall(whole[at:cut])
                at = cut
                if cut != len(whole):
                    time.sleep(0.25)

    def pump(self, a, b):
        try:
            while True:
                data = a.recv(65536)
                if not data:
                    break
                b.sendall(data)
        except OSError:
            pass
        finally:
            for s in (a, b):
                try:
                    s.close()
                except OSError:
                    pass

    def relay_udp(self, control):
        """Relay datagrams of one association, as the relay the reply names."""
        relay = self.keep(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        relay.bind(("127.0.0.1", 0))
        relay.settimeout(30)
        port = relay.getsockname()[1]
        with self.lock:
            mode = self.mode
        self.reply(control, 1 if mode == "udp-ip" else 3, port, 0)
        targets = {}

        def target_thread(target, peer):
            target.settimeout(30)
            try:
                while True:
                    data, _ = target.recvfrom(65536)
                    header = (b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") +
                              struct.pack("!H", 0))
                    relay.sendto(header + data, peer)
            except OSError:
                pass

        try:
            while True:
                data, peer = relay.recvfrom(65536)
                if len(data) < 10 or data[3] != 1:
                    continue
                addr = socket.inet_ntoa(data[4:8])
                dport = struct.unpack("!H", data[8:10])[0]
                target = targets.get(peer)
                if target is None:
                    target = targets[peer] = self.keep(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                    threading.Thread(target=target_thread, args=(target, peer), daemon=True).start()
                target.sendto(data[10:], (addr, dport))
        except OSError:
            pass

    def serve(self, c):
        try:
            f = c.makefile("rb")
            ver, n = self.read(f, 1)[0], self.read(f, 1)[0]
            self.read(f, n)
            c.sendall(b"\x05\x00")
            h = self.read(f, 4)
            if h[3] == 1:
                addr = socket.inet_ntoa(self.read(f, 4))
            elif h[3] == 4:
                addr = socket.inet_ntop(socket.AF_INET6, self.read(f, 16))
            else:
                addr = self.read(f, self.read(f, 1)[0]).decode()
            port = struct.unpack("!H", self.read(f, 2))[0]
            with self.lock:
                mode = self.mode
            if h[1] == 3:
                if mode == "udp-bad-name":
                    c.sendall(b"\x05\x00\x00\x03" + bytes([11]) + b"re lay.test" + struct.pack("!H", 9))
                    return
                self.relay_udp(c)
                while self.read(f, 1):
                    pass
                return
            if h[1] != 1:
                c.sendall(b"\x05\x07\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", 0))
                return
            name, pieces = mode.split("-")
            self.reply(c, 3 if name == "name" else 1, 0, int(pieces))
            up = self.keep(socket.create_connection((addr, port), 10))
            threading.Thread(target=self.pump, args=(c, up), daemon=True).start()
            self.pump(up, c)
        except OSError:
            pass


def run(t):
    parent = Parent()
    origin = socket.socket()
    origin.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    origin.bind(("127.0.0.1", 0))
    origin.listen(16)
    origin_port = origin.getsockname()[1]

    def origin_serve():
        while True:
            try:
                c, _ = origin.accept()
            except OSError:
                return

            def answer(c=c):
                try:
                    c.settimeout(10)
                    data = b""
                    while b"\r\n\r\n" not in data:
                        piece = c.recv(4096)
                        if not piece:
                            return
                        data += piece
                    body = b"answer-of-the-origin"
                    c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
                except OSError:
                    pass
                finally:
                    c.close()
            threading.Thread(target=answer, daemon=True).start()

    threading.Thread(target=origin_serve, daemon=True).start()

    httpproxy = t.free_port()
    smallbuf = t.free_port()
    socks = t.free_port()
    t.start("parent_reply", f"""
        log
        nserver 127.0.0.1
        nscache 1024
        nsrecord relay.test 127.0.0.1
        flush
        auth iponly
        allow *
        parent 1000 socks5 127.0.0.1 {parent.port}
        proxy -p{httpproxy}

        flush
        auth iponly
        allow *
        parent 1000 socks5 127.0.0.1 {parent.port}
        proxy -b2048 -p{smallbuf}

        flush
        auth iponly
        allow *
        parent 1000 socks5 127.0.0.1 {parent.port}
        socks -p{socks}
    """, ports=[httpproxy, smallbuf, socks])
    url = f"http://127.0.0.1:{origin_port}/x"
    through = f"127.0.0.1:{httpproxy}"

    try:
        # --- replies of a CONNECT, by the way they arrive ---------------------
        for mode, label in (
                ("ip-0", "in one write, with an IPv4 address"),
                ("ip-3", "in two writes, cut inside the head, with an IPv4 address"),
                ("ip-2", "in two writes, after two bytes of the head, with an IPv4 address"),
                ("name-0", "in one write, with a name"),
                ("name-4", "in two writes, the name after the head"),
                ("name-5", "in three writes, the length of the name apart"),
        ):
            parent.mode = mode
            r = t.http(url, proxy=through)
            t.eq(200, r.status, f"a request goes through a parent which writes its reply {label}")
            t.contains(r, "answer-of-the-origin", f"and the answer of the origin arrives ({label})")

        # --- a network buffer smaller than the negotiation needs ----------------
        # The negotiation must not depend on the buffer of the connection: it
        # is smaller than the negotiation here, and for the reads of a reply
        # to work in it a bigger one would have to be taken, which is not
        # kept for the request sent after the first reply.
        parent.mode = "ip-3"
        r = t.http(url, proxy=f"127.0.0.1:{smallbuf}")
        t.eq(200, r.status, "a request goes through a parent from a service started with -b2048")
        t.contains(r, "answer-of-the-origin", "and the answer of the origin arrives through it")

        # --- a UDP association, by the address the relay is given in -----------
        echo = t.udp_echo()
        guarded = f"127.0.0.1:{socks}"
        payload = b"a datagram through a relay"
        parent.mode = "udp-ip"
        reply, _ = t.socks_udp(guarded, "127.0.0.1", echo, payload)
        t.eq(b"echo:" + payload, reply, "a datagram goes through a relay named by its address")

        parent.mode = "udp-name"
        reply, _ = t.socks_udp(guarded, "127.0.0.1", echo, payload)
        t.eq(b"echo:" + payload, reply, "and through a relay named by a name")

        # The association is answered before the parent is asked, as its
        # destination is not known yet: the parent is asked for every
        # datagram, and one whose relay is no address goes nowhere.
        parent.mode = "udp-bad-name"
        reply, _ = t.socks_udp(guarded, "127.0.0.1", echo, payload)
        t.eq(None, reply, "a relay whose name is no name gives no datagram")
    finally:
        parent.close()
        origin.close()
