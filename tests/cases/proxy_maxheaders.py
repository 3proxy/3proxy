"""proxy -M: how many header lines a request may have, 100 by default. One
with more is refused as soon as the line over the limit has come: 400 Bad
Request, the connection closed, logged as 520. -M0 is no limit."""

import time


def request(origin, mark, nheaders):
    """A GET with so many header lines in all, the Host line among them."""
    lines = "".join(f"X-{i}: {i}\r\n" for i in range(nheaders - 1))
    return (f"GET http://127.0.0.1:{origin}/{mark} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            f"{lines}\r\n").encode()


def run(t):
    origin = t.free_port()
    # an origin which answers whatever it is sent and keeps the connection
    stop = t.raw_server(origin, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                        close_after=False)
    try:
        default = t.free_port()
        five = t.free_port()
        unlimited = t.free_port()
        server = t.start("proxy_maxheaders", f"""
            log
            auth iponly
            allow *

            # the default
            proxy -p{default}

            # five header lines
            flush
            auth iponly
            allow *
            proxy -p{five} -M5

            # no limit
            flush
            auth iponly
            allow *
            proxy -p{unlimited} -M0
        """, ports=[default, five, unlimited])
        at = f"127.0.0.1:{default}"

        # --- the default: 100 header lines ---------------------------------
        got, closed = t.raw_session(default, request(origin, "hundred", 100))
        t.contains(got, "200 OK", "a request with 100 header lines is answered")
        t.eq(False, closed, "and the connection stays for another request")
        got, closed = t.raw_session(default, request(origin, "101", 101))
        t.contains(got, "400 Bad Request", "one with 101 is refused")
        t.eq(True, closed, "and its connection is closed")
        t.eq(200, t.http(f"http://127.0.0.1:{origin}/after", proxy=at).status,
             "and the proxy answers the next client")

        # --- refused as soon as there are too many, the request not at its
        #     end: the last line, the empty one, never comes ----------------
        got, closed = t.raw_session(default, request(origin, "unfinished", 101)[:-2])
        t.contains(got, "400 Bad Request", "a request is refused before its last line comes")
        t.eq(True, closed, "and its connection is closed")

        # --- the same on a kept connection -----------------------------------
        got, closed = t.raw_session(default, request(origin, "kept", 5) +
                                    request(origin, "kepttoo", 101))
        t.eq(1, got.count("200 OK"), "on a kept connection, the request before is answered")
        t.contains(got, "400 Bad Request", "the one after it, with too many, is refused")
        t.eq(True, closed, "and the kept connection is closed")

        # --- -M5 ---------------------------------------------------------------
        got, closed = t.raw_session(five, request(origin, "five", 5))
        t.contains(got, "200 OK", "with -M5, a request with 5 header lines is answered")
        got, closed = t.raw_session(five, request(origin, "six", 6))
        t.contains(got, "400 Bad Request", "one with 6 is refused")
        t.eq(True, closed, "and its connection is closed")

        # --- -M0: no limit --------------------------------------------------------
        got, _ = t.raw_session(unlimited, request(origin, "twohundred", 200))
        t.contains(got, "200 OK", "with -M0, a request with 200 header lines is answered")

        # --- each refusal is logged, with a code of its own -------------------------
        refused = 4
        deadline = time.time() + 5
        lines = []
        while time.time() < deadline:
            lines = [line for line in server.output().splitlines() if " 00520 " in line]
            if len(lines) >= refused:
                break
            time.sleep(0.05)
        t.eq(refused, len(lines), "each refusal is logged as 520")
    finally:
        stop()

    # --- what is not an option --------------------------------------------------
    t.contains(t.run_config("maxheaders_negative", f"""
        log
        auth iponly
        allow *
        proxy -p{default} -M-1
    """), "Usage:", "a negative -M is rejected")
    t.contains(t.run_config("maxheaders_socks", f"""
        log
        auth iponly
        allow *
        socks -p{default} -M5
    """), "Usage:", "-M is no option of another service")
    t.contains(t.run_config("maxheaders_usage", f"""
        log
        auth iponly
        allow *
        proxy -Z
    """), "-M<N> - at most <N> header lines in a request", "the usage names the option")
