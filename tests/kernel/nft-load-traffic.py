#!/usr/bin/env python3
# Traffic helper for tests/kernel/nft-load.pl (runs inside the test's network namespaces; never on its own).
#
#   server <addr> <port> <statusfile>
#       accept TCP connections and hold them; close our side when the client closes (a half-closed connection is
#       still a live connection to conntrack and to connlimit). Writes "accepted <n> open <n>" to <statusfile>.
#   client
#       reads commands on stdin, answers one line per command on stdout:
#         open <dst> <port> <first> <nsrc> <per> <timeout>
#             sources are index first .. first+nsrc-1 in 10.80.0.0/15 (index i -> 10.80.0.0 + i); each opens <per>
#             connections; answers "ok <n> refused <n> timeout <n> other <n> secs <s>" (refused = RST, as REJECT
#             with tcp-reset gives). Connections that succeed are held.
#         closeall   close every held connection; answers "closed <n>"
#         quit
#   flood <dst> <port> <first> <nsrc> <pps> <seconds>
#       raw TCP SYNs, round robin over the sources, each with a new source port (each one a new connection to
#       conntrack), paced at <pps>; prints "sent <n> secs <s>".
#   connect_rate <src> <dst> <port> <per_second> <seconds>
#       one source, real connects at a steady rate, each closed at once; prints "ok <n> fail <n>".
import errno, ipaddress, os, resource, select, socket, struct, sys, time

BASE = int(ipaddress.IPv4Address('10.80.0.0'))

def src(i):
    return str(ipaddress.IPv4Address(BASE + i))

def raise_nofile():
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want = 400000
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (want, max(hard, want)))
    except (ValueError, OSError):
        resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))

def server(addr, port, statusfile):
    raise_nofile()
    l = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    l.bind((addr, int(port)))
    l.listen(65535)
    l.setblocking(False)
    ep = select.epoll()
    ep.register(l.fileno(), select.EPOLLIN)
    conns = {}
    accepted = 0
    last = 0
    while True:
        for fd, ev in ep.poll(0.2):
            if fd == l.fileno():
                while True:
                    try:
                        c, _ = l.accept()
                    except BlockingIOError:
                        break
                    except OSError:
                        break
                    c.setblocking(False)
                    conns[c.fileno()] = c
                    ep.register(c.fileno(), select.EPOLLIN | select.EPOLLRDHUP)
                    accepted += 1
            else:
                c = conns.get(fd)
                if c is None:
                    continue
                try:
                    data = c.recv(4096)
                except OSError:
                    data = b''
                if not data:
                    ep.unregister(fd)
                    c.close()
                    del conns[fd]
        now = time.time()
        if now - last > 0.5:
            with open(statusfile + '.tmp', 'w') as f:
                f.write('accepted %d open %d\n' % (accepted, len(conns)))
            os.replace(statusfile + '.tmp', statusfile)
            last = now

def client():
    raise_nofile()
    held = []
    for line in sys.stdin:
        a = line.split()
        if not a:
            continue
        if a[0] == 'quit':
            break
        if a[0] == 'closeall':
            n = len(held)
            for s in held:
                s.close()
            held = []
            print('closed %d' % n, flush=True)
            continue
        if a[0] != 'open':
            print('error unknown command', flush=True)
            continue
        dst, port, first, nsrc, per, timeout = a[1], int(a[2]), int(a[3]), int(a[4]), int(a[5]), float(a[6])
        todo = [(i, j) for i in range(first, first + nsrc) for j in range(per)]
        ok = refused = tmo = other = 0
        ep = select.epoll()
        inflight = {}
        t0 = time.time()
        k = 0
        batch = 2000
        while k < len(todo) or inflight:
            while k < len(todo) and len(inflight) < batch:
                i, _ = todo[k]
                k += 1
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.setblocking(False)
                s.bind((src(i), 0))
                rc = s.connect_ex((dst, port))
                if rc not in (0, errno.EINPROGRESS):
                    other += 1
                    s.close()
                    continue
                inflight[s.fileno()] = (s, time.time())
                ep.register(s.fileno(), select.EPOLLOUT)
            for fd, ev in ep.poll(0.05):
                s, _ = inflight.pop(fd)
                ep.unregister(fd)
                e = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if e == 0:
                    ok += 1
                    held.append(s)
                elif e in (errno.ECONNREFUSED, errno.ECONNRESET):
                    refused += 1
                    s.close()
                else:
                    other += 1
                    s.close()
            now = time.time()
            for fd in [fd for fd, (s, t) in inflight.items() if now - t > timeout]:
                s, _ = inflight.pop(fd)
                ep.unregister(fd)
                s.close()
                tmo += 1
        ep.close()
        print('ok %d refused %d timeout %d other %d secs %.2f' % (ok, refused, tmo, other, time.time() - t0), flush=True)

def csum(b):
    if len(b) % 2:
        b += b'\0'
    s = sum(struct.unpack('!%dH' % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return (~s) & 0xffff

def flood(dst, port, first, nsrc, pps, seconds):
    port, first, nsrc, pps, seconds = int(port), int(first), int(nsrc), int(pps), float(seconds)
    r = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    r.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    d = socket.inet_aton(dst)
    srcs = [socket.inet_aton(src(i)) for i in range(first, first + nsrc)]
    sent = 0
    t0 = time.time()
    tick = 0.01
    per_tick = max(1, int(pps * tick))
    nxt = t0
    sport = 1024
    while True:
        now = time.time()
        if now - t0 >= seconds:
            break
        for _ in range(per_tick):
            s = srcs[sent % nsrc]
            sport = sport + 1 if sport < 65000 else 1024
            seq = sent & 0xffffffff
            tcp = struct.pack('!HHIIBBHHH', sport, port, seq, 0, 5 << 4, 0x02, 64240, 0, 0)
            pseudo = s + d + struct.pack('!BBH', 0, socket.IPPROTO_TCP, len(tcp))
            tcp = tcp[:16] + struct.pack('!H', csum(pseudo + tcp)) + tcp[18:]
            ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), sent & 0xffff, 0, 64, socket.IPPROTO_TCP, 0, s, d)
            ip = ip[:10] + struct.pack('!H', csum(ip)) + ip[12:]
            try:
                r.sendto(ip + tcp, (dst, 0))
                sent += 1
            except OSError:
                pass
        nxt += tick
        delay = nxt - time.time()
        if delay > 0:
            time.sleep(delay)
    print('sent %d secs %.2f' % (sent, time.time() - t0), flush=True)

def connect_rate(s, dst, port, per_second, seconds):
    port, per_second, seconds = int(port), float(per_second), float(seconds)
    ok = fail = 0
    t0 = time.time()
    k = 0
    while time.time() - t0 < seconds:
        c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        c.settimeout(2)
        c.bind((s, 0))
        try:
            c.connect((dst, port))
            ok += 1
        except OSError:
            fail += 1
        c.close()
        k += 1
        delay = t0 + k / per_second - time.time()
        if delay > 0:
            time.sleep(delay)
    print('ok %d fail %d' % (ok, fail), flush=True)

if __name__ == '__main__':
    m = sys.argv[1]
    if m == 'server':
        server(*sys.argv[2:5])
    elif m == 'client':
        client()
    elif m == 'flood':
        flood(*sys.argv[2:8])
    elif m == 'connect_rate':
        connect_rate(*sys.argv[2:7])
    else:
        sys.exit('unknown mode ' + m)
