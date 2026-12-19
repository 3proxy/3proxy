"""UDP services with a network buffer smaller than a datagram: a large
datagram is bounded by the buffer actually allocated, not by the compile-time
UDPBUFSIZE."""


def run(t):
    echo = t.udp_echo()
    sup = t.free_port()
    mapped = t.free_port()
    direct = t.free_port()
    socks = t.free_port()

    t.start("udp_buffers", f"""
        log
        auth iponly
        allow *
        socks -p{sup}

        flush
        auth iponly
        allow *
        parent 1000 socks5 127.0.0.1 {sup}
        udppm -b4096 {mapped} 127.0.0.1 {echo}

        flush
        auth iponly
        allow *
        udppm -b4096 {direct} 127.0.0.1 {echo}

        flush
        auth iponly
        allow *
        socks -b4096 -p{socks}
    """, ports=[sup, socks])

    t.wait_udp(mapped)
    t.wait_udp(direct)

    big = b"x" * 8000
    t.eq(b"echo:" + big, t.udp_exchange(mapped, big),
         "a large datagram through a SOCKS5 parent is bounded by the buffer")
    t.eq(b"echo:" + big, t.udp_exchange(direct, big),
         "a large datagram through udppm is bounded by the buffer")
    reply, _ = t.socks_udp(f"127.0.0.1:{socks}", "127.0.0.1", echo, big)
    t.eq(b"echo:" + big, reply,
         "a large datagram through a SOCKS5 association is bounded by the buffer")
