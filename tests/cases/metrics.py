"""The metrics page of the admin interface, in the format Prometheus reads."""

import re
import socket
import time


def samples(reply):
    """The samples of a metrics page, as {'name{labels}': value}."""
    found = {}
    for line in reply.text.splitlines():
        if not line or line.startswith("#"):
            continue
        name, _, value = line.rpartition(" ")
        found[name] = float(value) if "." in value else int(value)
    return found


def run(t):
    if not t.skip_unless("httpsrv"):
        return
    adm = t.free_port()
    lim = t.free_port()
    web = t.free_port()
    prx = t.free_port()
    own = t.free_port()
    t.start("metrics", f"""
        log
        auth iponly
        allow *
        countin 1 D 100 * * *
        nocountin * 127.0.0.2
        admin -p{adm}

        flush
        auth iponly
        allow *
        admin -p{lim} -s1

        flush
        auth iponly
        allow *
        http data * /data
        httpsrv -p{web}

        flush
        auth iponly
        deny * * * * HTTP_POST
        allow *
        proxy -p{prx}

        flush
        auth iponly
        allow *
        http admin_metrics * /metrics
        httpsrv -p{own}
    """, ports=[adm, lim, web, prx, own])

    url = f"http://127.0.0.1:{adm}"
    origin = f"http://127.0.0.1:{web}"
    proxy = f"127.0.0.1:{prx}"

    def service(name, port, rest=""):
        return (f'_3proxy_service_{name}{{service="PROXY",address="0.0.0.0",'
                f'port="{port}"{rest}}}')

    def wait_for(key, value):
        """A request is counted when it is logged, after the reply."""
        deadline = time.time() + 5
        while True:
            now = samples(t.http(url + "/M"))
            if now.get(key, 0) >= value or time.time() > deadline:
                return now
            time.sleep(0.05)

    def wait_gone(key):
        """A client leaves the service a moment after its request is logged."""
        deadline = time.time() + 5
        while True:
            now = samples(t.http(url + "/M"))
            if not now.get(key) or time.time() > deadline:
                return now.get(key)
            time.sleep(0.05)

    # --- the page -------------------------------------------------------
    r = t.http(url + "/M")
    t.eq(200, r.status, "the metrics page")
    t.contains(r.header("Content-Type") or "", "text/plain",
               "the page is plain text")
    t.contains(r, "_3proxy_build_info{version=", "the version is reported")
    t.contains(t.http(url + "/metrics"), "_3proxy_build_info{version=",
               "the page answers on /metrics too, where Prometheus looks")
    t.contains(t.http(url + "/"), "HREF='/M'", "the menu links to the metrics")

    # the format
    bad = [line for line in r.text.splitlines() if line and not re.match(
        r'^(# (HELP|TYPE) _3proxy_\w+ .+|_3proxy_\w+\{[^{}]*\} \d+(\.\d+)?)$', line)]
    t.eq([], bad, "every line is a comment or a sample")
    types = re.findall(r"^# TYPE (\w+) ", r.text, re.M)
    t.eq(len(types), len(set(types)), "a metric is declared once")
    # one bad name and Prometheus refuses the whole page
    names = set(re.findall(r"^(?:# (?:HELP|TYPE) )?([^ {#]+)", r.text, re.M))
    t.eq([], sorted(n for n in names
                    if not re.match(r"^[a-zA-Z_:][a-zA-Z0-9_:]*$", n)),
         "every name is one Prometheus takes")
    order = [m.group(1) for m in re.finditer(r"^(?:# TYPE )?(\w+)[ {]",
                                             r.text, re.M)]
    order = [re.sub(r"_(sum|count)$", "", name) for name in order]
    groups = [name for i, name in enumerate(order)
              if not i or order[i - 1] != name]
    t.eq(len(groups), len(set(groups)), "the samples of a metric are together")
    t.eq(len(samples(r)), len([l for l in r.text.splitlines()
                               if l and not l.startswith("#")]),
         "no sample is given twice")

    # --- what a service was started with --------------------------------
    # the harness has connected to every port, so counters are compared
    # with what they were
    ok = service("requests_total", prx, ',result="ok"')
    connections = service("connections_total", prx)
    t.eq(0, wait_gone(service("clients", prx)),
         "a service nobody is connected to has no clients")
    before = samples(t.http(url + "/M"))
    t.ok("the limit of clients is reported") if before.get(
        service("clients_max", prx), 0) > 0 else t.fail(
        "the limit of clients is reported")
    started = before.get(service("start_time_seconds", prx), 0)
    t.in_range(started, int(time.time()) - 300, int(time.time()) + 5,
               "the service reports when it started")

    # --- requests are counted --------------------------------------------
    for _ in range(3):
        t.eq(1000, t.http(origin + "/data?size=1000", proxy=proxy).length,
             "a request through the proxy")
    now = wait_for(ok, before[ok] + 3)
    t.eq(before[ok] + 3, now.get(ok), "three requests are counted")
    t.eq(before[connections] + 3, now.get(connections),
         "and the three connections they came on")
    t.eq(0, now.get(service("requests_total", prx, ',result="denied"')),
         "none of them denied")
    errors = [key for key, value in now.items()
              if key.startswith(service("requests_total", prx)[:-1])
              and 'result="ok"' not in key and value]
    t.eq([], errors, "and none with an error")
    received = now.get(service("bytes_total", prx, ',direction="in"'), 0)
    t.in_range(received, 3000, 6000,
               "the bytes received are the bodies and their headers")
    sent = now.get(service("bytes_total", prx, ',direction="out"'), 0)
    t.in_range(sent, 1, 3000, "the bytes sent are the requests")
    t.eq(0, wait_gone(service("clients", prx)), "no client is left connected")

    # --- a request refused by a rule -------------------------------------
    t.http(origin + "/data", proxy=proxy, method="POST", body="x")
    denied = service("requests_total", prx, ',result="denied"')
    now = wait_for(denied, 1)
    t.eq(1, now.get(denied), "a request refused by a rule is counted as denied")
    t.eq(before[ok] + 3, now.get(ok), "and not as a good one")

    # --- a request which fails -------------------------------------------
    t.http(f"http://127.0.0.1:{t.free_port()}/", proxy=proxy)
    refused = service("requests_total", prx, ',result="connect"')
    now = wait_for(refused, 1)
    t.eq(1, now.get(refused),
         "a request to a closed port is counted as a failed connection")
    for result in ("parent", "aborted", "resolve", "failed"):
        t.eq(0, now.get(service("requests_total", prx, f',result="{result}"')),
             f"and not as {result}")

    # --- the time requests take -------------------------------------------
    total = service("request_duration_seconds_sum", prx)
    count = service("request_duration_seconds_count", prx)
    was = samples(t.http(url + "/M"))
    t.eq(sum(value for key, value in was.items()
             if key.startswith(service("requests_total", prx)[:-1])),
         was.get(count), "the durations are of the requests counted")
    t.http(origin + "/data?size=4096&block=1024&delay=100", proxy=proxy)
    now = wait_for(count, was[count] + 1)
    t.eq(was[count] + 1, now.get(count), "a slow request is one more")
    took = now.get(total, 0) - was[total]
    if 0.25 <= took <= 3:
        t.ok("and the time it took is added")
    else:
        t.fail("and the time it took is added", "0.25 to 3 seconds", took)

    # --- a client being served -------------------------------------------
    conn = socket.create_connection(("127.0.0.1", prx), 5)
    clients = service("clients", prx)
    now = wait_for(clients, 1)
    t.eq(1, now.get(clients), "a connected client is counted")
    conn.close()
    t.eq(0, wait_gone(clients), "and no longer once it is gone")

    # --- the traffic counters --------------------------------------------
    counter = ('_3proxy_counter_bytes{counter="0",number="1",'
               'action="countin",type="day"}')
    limit = counter.replace("counter_bytes", "counter_limit_bytes")
    now = samples(t.http(url + "/M"))
    t.eq(now.get(service("bytes_total", prx, ',direction="in"')),
         now.get(counter), "the counter holds what the proxy received")
    t.eq(100 * 1024 * 1024, now.get(limit), "the limit of the counter is reported")
    t.not_contains(t.http(url + "/M"), "nocountin",
                   "an exclusion is not a counter")

    # --- limited mode ------------------------------------------------------
    limited = t.http(f"http://127.0.0.1:{lim}/M")
    t.eq(200, limited.status, "limited mode serves the metrics")
    t.contains(limited, "_3proxy_counter_bytes{", "with the counters")
    t.not_contains(limited, "_3proxy_service_", "and without the services")

    # --- as an operation of httpsrv ----------------------------------------
    r = t.http(f"http://127.0.0.1:{own}/metrics")
    t.eq(200, r.status, "admin_metrics serves a rule of httpsrv")
    t.contains(r, "_3proxy_service_connections_total{", "with the same page")
