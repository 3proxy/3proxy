"""Empty lines before a request in the HTTP proxy (GHSA-76jj-3h9m-f5cq).

One is skipped, as RFC 7230 lets a client send it. A second in a row ends
the connection: with every one skipped, a client sending nothing but CRLF
kept its connection, and its slot, for as long as it liked, and the buffer
the lines were read into grew for as long as it went on."""

import socket
import subprocess
import time


def rss_mb(pid):
    """A process's resident memory in MB, None where it cannot be read."""
    try:
        done = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)],
                              stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    size = done.stdout.decode("ascii", "replace").strip()
    return int(size) // 1024 if size.isdigit() else None


def in_two_pieces(port, first, pause, second):
    """Send two pieces with a pause between them, so that the proxy reads
    them apart, and return what came back after the second."""
    got = b""
    with socket.create_connection(("127.0.0.1", port), 10) as sock:
        sock.sendall(first)
        time.sleep(pause)
        try:
            sock.sendall(second)
        except OSError:
            pass        # ended on the first piece, which is an answer too
        sock.settimeout(5)
        try:
            while True:
                piece = sock.recv(65536)
                if not piece:
                    break
                got += piece
        except OSError:
            pass
    return got.decode("latin-1")


def run(t):
    if not t.skip_unless("httpsrv"):
        return
    srv = t.free_port()
    prx = t.free_port()
    server = t.start("proxy_empty_lines", f"""
        log
        auth iponly
        allow *
        http echo * /echo**
        httpsrv -p{srv}

        # an open proxy
        flush
        auth iponly
        allow *
        proxy -p{prx}
    """, ports=[srv, prx])
    at = f"127.0.0.1:{prx}"
    origin = f"http://127.0.0.1:{srv}"

    def request(mark, headers=""):
        return (f"GET {origin}/echo?{mark} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{srv}\r\n{headers}\r\n").encode()

    # --- one empty line is skipped -----------------------------------------
    got, _ = t.raw_session(prx, b"\r\n" + request("one", "Connection: close\r\n"))
    t.contains(got, "200 OK", "a request after one empty line is answered")

    # --- a second one ends the connection -----------------------------------
    got, closed = t.raw_session(prx, b"\r\n\r\n" + request("two"))
    t.contains(got, "400 Bad Request", "a request after two empty lines is refused")
    t.eq(True, closed, "and its connection is closed")
    t.contains(in_two_pieces(prx, b"\r\n", 0.3, b"\r\n"), "400 Bad Request",
               "the second one coming in a later read as well")
    t.eq(200, t.http(origin + "/echo?after", proxy=at).status,
         "and the proxy answers the next client")

    # --- the same before the next request of a kept connection --------------
    got, _ = t.raw_session(prx, request("kept1") + b"\r\n" +
                           request("kept2", "Connection: close\r\n"), quiet=2)
    t.eq(2, got.count("200 OK"),
         "on a kept connection, the request after one empty line is answered")
    got, closed = t.raw_session(prx, request("kept3") + b"\r\n\r\n" + request("kept4"))
    t.eq(1, got.count("200 OK"), "the request before two empty lines is answered")
    t.contains(got, "400 Bad Request", "the one after them is refused")
    t.eq(True, closed, "and the kept connection is closed")

    # --- a flood of them: cut off, and no memory kept for what came ---------
    flood = 32 * 1024 * 1024
    before = rss_mb(server.proc.pid)
    sent = 0
    cut = False
    sock = socket.create_connection(("127.0.0.1", prx), 10)
    try:
        while sent < flood:
            sock.sendall(b"\r\n" * 32768)
            sent += 65536
    except OSError:
        cut = True        # the proxy ended the connection
    after = rss_mb(server.proc.pid)
    sock.close()
    t.ok("a flood of empty lines is cut off") if cut else \
        t.fail("a flood of empty lines is cut off", "the connection ended",
               f"{sent // (1024 * 1024)} MiB taken, the connection still open")
    if before is not None and after is not None:
        t.ok("and takes no memory of its own") if after - before < 8 else \
            t.fail("and takes no memory of its own", "under 8 MB more",
                   f"{after - before} MB more")
    else:
        t.skip("and takes no memory of its own (no ps to read it with)")
    t.eq(200, t.http(origin + "/echo?flooded", proxy=at).status,
         "and the proxy answers after it")

    # --- each refusal is logged, with a code of its own ----------------------
    refused = 4
    deadline = time.time() + 5
    lines = []
    while time.time() < deadline:
        lines = [line for line in server.output().splitlines() if " 00509 " in line]
        if len(lines) >= refused:
            break
        time.sleep(0.05)
    t.eq(refused, len(lines), "each refusal is logged as 509")
