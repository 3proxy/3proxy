"""The authentication cache: only a key computed by cacheauth may be stored,
so a service without cacheauth cannot seed the cache under an all-zero key."""


def run(t):
    if not t.skip_unless("httpsrv"):
        return
    origin = t.free_port()
    strong = t.free_port()
    cached = t.free_port()
    cacheacl = t.free_port()

    t.start("authcache", f"""
        log
        auth iponly
        allow *
        http echo * /echo**
        httpsrv -p{origin}

        authcache user,pass 60
        flush
        auth strong
        users alice:CL:secret
        allow alice
        socks -p{strong}

        flush
        auth cache strong
        users alice:CL:secret
        allow alice
        socks -p{cached}

        flush
        auth cacheacl
        allow bob
        socks -p{cacheacl}
    """, ports=[origin, strong, cached, cacheacl])

    url = f"http://127.0.0.1:{origin}/echo"
    empty = ("", "")
    t.ne(None, t.socks_connect(f"127.0.0.1:{cacheacl}", "127.0.0.1", origin,
                               auth=empty),
         "empty credentials are refused before the cache is seeded")

    t.eq(200, t.socks_http(f"127.0.0.1:{strong}", url,
                           auth=("alice", "secret")).status,
         "a user authenticated by auth strong")
    t.ne(None, t.socks_connect(f"127.0.0.1:{cacheacl}", "127.0.0.1", origin,
                               auth=empty),
         "empty credentials are refused after the cache is seeded")
    t.ne(None, t.socks_connect(f"127.0.0.1:{cacheacl}", "127.0.0.1", origin,
                               auth=("alice", "secret")),
         "auth strong alone does not seed the cache")

    t.eq(200, t.socks_http(f"127.0.0.1:{cached}", url,
                           auth=("alice", "secret")).status,
         "a user authenticated by auth cache strong")
    t.eq(200, t.socks_http(f"127.0.0.1:{cacheacl}", url,
                           auth=("alice", "secret")).status,
         "the cached user can use the cacheacl service")
