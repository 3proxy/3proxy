"""ftppr: PASS after PASS on one connection whose server is gone leaves the
proxy's memory where it was (GHSA-9j82-hm63-894q)."""

import socket
import subprocess
import threading


def rss_kb(pid):
    """A process's resident memory in KiB, None where it cannot be read."""
    try:
        done = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)],
                              stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    size = done.stdout.decode("ascii", "replace").strip()
    return int(size) if size.isdigit() else None


def gone_server(listener):
    """Greets every client and is gone: a login attempt ends at once."""
    while True:
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        try:
            conn.sendall(b"220 Gone soon\r\n")
        except OSError:
            pass
        conn.close()


def run(t):
    if not t.skip_unless("ftppr"):
        return
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    threading.Thread(target=gone_server, args=(listener,), daemon=True).start()
    port = t.free_port()
    server = t.start("ftppr_pass", f"""
        log
        auth none
        ftppr -p{port}
    """, ports=[port])
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    f = s.makefile("rb")
    try:
        if not f.readline():
            # without WITH_FTP the service closes the connection at once
            t.skip("the FTP proxy (not built in this configuration)")
            return
        s.sendall(b"USER a@127.0.0.1:%d\r\n" % listener.getsockname()[1])
        t.eq(b"331", f.readline()[:3], "the user is taken")

        # a password of a length every build keeps, as often as the client
        # likes: the server answers none of them and the connection goes on
        count = 100000
        payload = b"PASS " + b"x" * 120 + b"\r\n"
        before = rss_kb(server.proc.pid)
        try:
            for _ in range(count):
                s.sendall(payload)
            s.sendall(b"QUIT\r\n")
        except OSError as exc:
            t.fail(f"{count} PASS are taken on one connection", "all of them", exc)
        # through with them, the proxy ends the connection itself
        f.read()
        after = rss_kb(server.proc.pid)
        if before is None or after is None:
            t.skip("the proxy's memory (no ps to read it with)")
        else:
            t.ok("and its memory stays where it was") if after - before < 4096 else \
                t.fail("and its memory stays where it was", "under 4 MiB more",
                       f"{after - before} KiB more")
    finally:
        s.close()
        listener.close()
