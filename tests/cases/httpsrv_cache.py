"""The httpsrv file cache: path aliases, its size limit and cache disabling."""

import os


def run(t):
    if not t.skip_unless("httpsrv"):
        return
    root = os.path.join(t.tmpdir, "web")
    os.makedirs(os.path.join(root, "dir", "sub"), exist_ok=True)
    target = os.path.join(root, "dir", "sub", "blob.bin")
    with open(target, "wb") as fp:
        fp.write(b"a" * 200)
    cached = t.free_port()
    limited = t.free_port()
    t.start("httpsrv_cache", f"""
        log
        auth iponly
        allow *
        http_cache_size 1M
        http cache * /img/** "{root}/$1" * 60
        httpsrv -p{cached}
    """, ports=[cached])
    t.start("httpsrv_cache_small", f"""
        log
        auth iponly
        allow *
        http_cache_size 100
        http cache * /small/** "{root}/$1" * 60
        httpsrv -p{limited}
    """, ports=[limited])

    url = f"http://127.0.0.1:{cached}"
    small = f"http://127.0.0.1:{limited}"

    # Repeated slashes name the same file and must share one cache entry.
    for path in ("/img/dir/sub/blob.bin", "/img//dir/sub/blob.bin",
                 "/img/////dir///sub/blob.bin"):
        r = t.http(url + path, method="HEAD")
        t.eq(200, r.status, "an alias path is served")
        t.eq("200", r.header("Content-Length"), "with the file length")

    t.contains(t.http(url + "/img/dir/sub/blob.bin"), "a" * 200,
               "the first alias is cached")
    with open(target, "wb") as fp:
        fp.write(b"b" * 200)
    t.contains(t.http(url + "/img//dir/sub/blob.bin"), "a" * 200,
               "an alias within max-age uses the same cache entry")

    # A file larger than http_cache_size is served by file, not cached.
    t.contains(t.http(small + "/small/dir/sub/blob.bin"), "b" * 200,
               "a file above the cache limit is served")
    with open(target, "wb") as fp:
        fp.write(b"c" * 200)
    t.contains(t.http(small + "/small/dir/sub/blob.bin"), "c" * 200,
               "and is read again rather than cached")

    # Two 200 byte files fill a 400 byte cache; the third evicts the oldest.
    evict = t.free_port()
    for name, value in (("one.bin", b"1"), ("two.bin", b"2"),
                        ("three.bin", b"3")):
        with open(os.path.join(root, name), "wb") as fp:
            fp.write(value * 200)
    t.start("httpsrv_cache_evict", f"""
        log
        auth iponly
        allow *
        http_cache_size 400
        http cache * /e/** "{root}/$1" * 60
        httpsrv -p{evict}
    """, ports=[evict])
    evurl = f"http://127.0.0.1:{evict}"
    t.contains(t.http(evurl + "/e/one.bin"), "1" * 200, "the first file is cached")
    t.contains(t.http(evurl + "/e/two.bin"), "2" * 200, "the second file is cached")
    with open(os.path.join(root, "one.bin"), "wb") as fp:
        fp.write(b"x" * 200)
    t.contains(t.http(evurl + "/e/three.bin"), "3" * 200, "the third file is cached")
    t.contains(t.http(evurl + "/e/one.bin"), "x" * 200,
               "and the oldest entry was evicted")
