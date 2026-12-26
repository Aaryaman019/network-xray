#!/usr/bin/env python3
"""Test traffic for the lab. The client asks, the server answers.

  workload.py server MODE [N]       normal | slow (N = seconds per reply) | noaccept (N = queue length)
  workload.py client MODE SECS [N]  normal | timed (also prints the average wait in ms) | bulk | slowread (N = seconds between reads, 0 = never reads)
                                    | flood (N = connections per second)
"""
import socket, sys, threading, time

ADDR = ("10.0.2.2", 8080)
REQ = 100                 # request size in bytes
SMALL, BIG = 20_000, 50_000_000
REPLY = {}                # filled by the server before it starts


def read_exact(s, n):
    while n:
        d = s.recv(min(n, 65536))
        if not d:
            return False
        n -= len(d)
    return True


def handle(s, delay):
    """Each request is 100 bytes; its first byte says how big the reply is."""
    try:
        while True:
            first = s.recv(1)
            if not first or not read_exact(s, REQ - 1):
                return
            if delay:
                time.sleep(delay)                      # the "slow application"
            s.sendall(REPLY[first])
    except OSError:
        pass
    finally:
        s.close()


def server(mode, n=None):
    REPLY.update({b"S": b"x" * SMALL, b"B": b"x" * BIG})
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(ADDR)
    ls.listen(int(n or 2) if mode == "noaccept" else 128)
    if mode == "noaccept":
        time.sleep(3600)                               # never calls accept()
    while True:
        s, _ = ls.accept()
        delay = (n or 0.3) if mode == "slow" else 0
        threading.Thread(target=handle, args=(s, delay), daemon=True).start()


def client(mode, secs, n=None):
    end = time.time() + secs
    if mode == "flood":                                # many new connections
        socks = []
        while time.time() < end:
            s = socket.socket()
            s.setblocking(False)
            s.connect_ex(ADDR)
            socks.append(s)
            time.sleep(1 / (n or 10))
        return
    s = socket.create_connection(ADDR, timeout=30)
    if mode == "bulk":
        s.settimeout(1)
        s.sendall(b"B" * REQ)
        while time.time() < end:
            try:
                if not s.recv(65536):
                    return
            except TimeoutError:
                pass
    elif mode == "slowread":                           # asks for a lot, hardly reads
        s.sendall(b"B" * REQ)
        while (left := end - time.time()) > 0:
            time.sleep(min(left, n) if n else left)
            s.recv(32768)
    else:
        took = []
        while time.time() < end:
            began = time.time()
            s.sendall(b"S" * REQ)
            if not read_exact(s, SMALL):
                return
            took.append(time.time() - began)
            time.sleep(0.02)
        if mode == "timed" and took:
            print(f"{1000 * sum(took) / len(took):.0f}")


if __name__ == "__main__":
    nums = [float(a) for a in sys.argv[3:]]
    try:
        if sys.argv[1] == "server":
            server(sys.argv[2], *nums)
        else:
            client(sys.argv[2], *nums)
    except (KeyboardInterrupt, OSError):
        pass
