"""TLS to a parent on a Unix socket: it has no host of its own, so with
ssl_client_verify it has to be named by ssl_client_sni, and without
ssl_client_verify it is used as it is.

Cases skip when the build has no TLS or no Unix sockets, or when openssl is
missing."""

import os
import time


def run(t):
    if not t.skip_unless("httpsrv", "ssl", "unix"):
        return
    certs = t.certs()
    if not certs:
        t.skip("TLS (openssl is not available to generate certificates)")
        return

    origin = t.free_port()
    path = os.path.join(t.tmpdir, "tls-parent.sock")
    t.start("ssl_unix_parent", f"""
        log
        auth iponly
        allow *
        http echo * /echo**
        httpsrv -p{origin}

        flush
        ssl_server_cert {certs.server}
        ssl_server_key {certs.server_key}
        ssl_serv
        auth iponly
        allow *
        proxy -iunix:{path}
    """, ports=[origin])

    # a build without Unix sockets never makes the file
    deadline = time.time() + 5
    while time.time() < deadline and not os.path.exists(path):
        time.sleep(0.05)
    if not os.path.exists(path):
        t.skip("a TLS service on a Unix socket (not supported by this build)")
        return

    strict = t.free_port()
    named = t.free_port()
    wrong = t.free_port()
    plain = t.free_port()
    t.start("ssl_unix_client", f"""
        log
        ssl_client_mode 3
        ssl_client_ca_file {certs.ca}
        ssl_client_verify
        ssl_cli
        auth iponly
        allow *
        parent 1000 connects unix:{path} 0
        proxy -p{strict}

        flush
        ssl_client_sni sni.test
        auth iponly
        allow *
        parent 1000 connects unix:{path} 0
        proxy -p{named}

        flush
        ssl_client_sni missing.test
        auth iponly
        allow *
        parent 1000 connects unix:{path} 0
        proxy -p{wrong}

        flush
        ssl_client_sni
        ssl_client_no_verify
        auth iponly
        allow *
        parent 1000 connects unix:{path} 0
        proxy -p{plain}
    """, ports=[strict, named, wrong, plain])

    url = f"http://127.0.0.1:{origin}/echo"
    t.ne(200, t.http(url, proxy=f"127.0.0.1:{strict}").status,
         "ssl_client_verify refuses a parent which has no host to verify")
    t.eq(200, t.http(url, proxy=f"127.0.0.1:{named}").status,
         "and accepts it when ssl_client_sni names it")
    t.ne(200, t.http(url, proxy=f"127.0.0.1:{wrong}").status,
         "a certificate which does not name the ssl_client_sni is refused")
    t.eq(200, t.http(url, proxy=f"127.0.0.1:{plain}").status,
         "without ssl_client_verify the parent is used as it is")
