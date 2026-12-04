"""-M: how many header lines a request may have, 64 by default, an option of
proxy and of httpsrv. A request with more is refused as soon as the line over
the limit has come: 400 Bad Request, the connection closed, logged as 520 by
the proxy and as 712 by httpsrv. -M0 is no limit."""

import time


def headers(n):
    """So many header lines in all, the Host line among them."""
    return "Host: 127.0.0.1\r\n" + "".join(f"X-{i}: {i}\r\n" for i in range(n - 1))


def proxied(origin, mark, n):
    """A request for an origin, as a client sends it to a proxy."""
    return f"GET http://127.0.0.1:{origin}/{mark} HTTP/1.1\r\n{headers(n)}\r\n".encode()


def local(mark, n, path="/echo"):
    """A request for the server itself."""
    return f"GET {path}?{mark} HTTP/1.1\r\n{headers(n)}\r\n".encode()


def refused(t, port, data, what):
    """The request is refused and its connection closed."""
    got, closed = t.raw_session(port, data)
    t.contains(got, "400 Bad Request", what)
    t.eq(True, closed, "and its connection is closed")


def logged(server, code):
    return [line for line in server.output().splitlines() if f" {code} " in line]


def run(t):
    http = t.has("httpsrv")
    origin = t.free_port()
    # an origin which answers whatever it is sent and keeps the connection
    stop = t.raw_server(origin, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                        close_after=False)
    try:
        default = t.free_port()
        five = t.free_port()
        unlimited = t.free_port()
        hs_default, hs_five, hs_unlimited, adm = (t.free_port() for _ in range(4))
        rules = "http echo * /echo**" if http else ""
        server = t.start("proxy_maxheaders", f"""
            log
            auth iponly
            allow *
            {rules}

            # the default
            proxy -p{default}
            {f'httpsrv -p{hs_default}' if http else ''}

            # five header lines
            flush
            auth iponly
            allow *
            {rules}
            proxy -p{five} -M5
            {f'httpsrv -p{hs_five} -M5' if http else ''}
            {f'admin -p{adm} -M5' if http else ''}

            # no limit
            flush
            auth iponly
            allow *
            {rules}
            proxy -p{unlimited} -M0
            {f'httpsrv -p{hs_unlimited} -M0' if http else ''}
        """, ports=[default, five, unlimited] + ([hs_default, hs_five, hs_unlimited, adm] if http else []))
        at = f"127.0.0.1:{default}"

        # --- the proxy's default: 64 header lines -----------------------------
        got, closed = t.raw_session(default, proxied(origin, "sixtyfour", 64))
        t.contains(got, "200 OK", "a request with 64 header lines is proxied")
        t.eq(False, closed, "and the connection stays for another request")
        refused(t, default, proxied(origin, "65", 65), "one with 65 is refused")
        t.eq(200, t.http(f"http://127.0.0.1:{origin}/after", proxy=at).status,
             "and the proxy answers the next client")

        # --- refused as soon as there are too many, the request not at its
        #     end: the last line, the empty one, never comes ----------------
        refused(t, default, proxied(origin, "unfinished", 65)[:-2],
                "a request is refused before its last line comes")

        # --- the same on a kept connection -------------------------------------
        got, closed = t.raw_session(default, proxied(origin, "kept", 5) +
                                    proxied(origin, "kepttoo", 65))
        t.eq(1, got.count("200 OK"), "on a kept connection, the request before is proxied")
        t.contains(got, "400 Bad Request", "the one after it, with too many, is refused")
        t.eq(True, closed, "and the kept connection is closed")

        # --- -M5 ------------------------------------------------------------------
        got, closed = t.raw_session(five, proxied(origin, "five", 5))
        t.contains(got, "200 OK", "with -M5, a request with 5 header lines is proxied")
        refused(t, five, proxied(origin, "six", 6), "one with 6 is refused")

        # --- -M0: no limit -----------------------------------------------------------
        got, _ = t.raw_session(unlimited, proxied(origin, "twohundred", 200))
        t.contains(got, "200 OK", "with -M0, a request with 200 header lines is proxied")

        if not http:
            t.skip("httpsrv's -M (built without httpsrv)")
        else:
            # --- httpsrv's default: 64 header lines --------------------------------
            got, closed = t.raw_session(hs_default, local("sixtyfour", 64))
            t.contains(got, "200 OK", "httpsrv answers a request with 64 header lines")
            t.eq(False, closed, "and keeps the connection for another request")
            refused(t, hs_default, local("65", 65), "one with 65 it refuses")
            refused(t, hs_default, local("unfinished", 65)[:-2],
                    "httpsrv refuses one before its last line comes")

            # --- -M5 on httpsrv, and on admin, which is the same service ------------
            got, closed = t.raw_session(hs_five, local("five", 5))
            t.contains(got, "200 OK", "with -M5, httpsrv answers a request with 5 header lines")
            refused(t, hs_five, local("six", 6), "one with 6 it refuses")
            got, _ = t.raw_session(adm, local("x", 5, "/C"))
            t.contains(got, "200 OK", "admin takes the option: 5 header lines are answered")
            refused(t, adm, local("x", 6, "/C"), "and 6 are refused")

            # --- -M0 on httpsrv: no limit ---------------------------------------------
            got, _ = t.raw_session(hs_unlimited, local("twohundred", 200))
            t.contains(got, "200 OK", "with -M0, httpsrv answers a request with 200 header lines")

        # --- each refusal is logged, with a code of the service's own ---------------
        want = {"00520": 4, "00712": 4 if http else 0}
        deadline = time.time() + 5
        while time.time() < deadline and any(len(logged(server, c)) < n for c, n in want.items()):
            time.sleep(0.05)
        t.eq(4, len(logged(server, "00520")), "each refusal of the proxy is logged as 520")
        if http:
            t.eq(4, len(logged(server, "00712")), "each refusal of httpsrv as 712")
    finally:
        stop()

    # --- what is not an option ------------------------------------------------------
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
    if http:
        t.contains(t.run_config("maxheaders_usage_httpsrv", f"""
            log
            auth iponly
            allow *
            httpsrv -Z
        """), "-M<N> - at most <N> header lines in a request", "for httpsrv too")
