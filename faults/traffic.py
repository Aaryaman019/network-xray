#!/usr/bin/env python3
"""Tiny bulk-transfer tool for the fault lab (no iperf3 needed).

  traffic.py server --port 5201 [--rcvbuf 16384] [--read-bps 20000]
  traffic.py client --host 10.77.1.2 --port 5201 --seconds 15 [--sndbuf 262144]
"""
import argparse
import socket
import threading
import time


def serve(args):
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if args.rcvbuf:
        # Must be set before listen(): the window scale is negotiated in the
        # handshake and a small buffer means a small advertised window.
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, args.rcvbuf)
    ls.bind((args.bind, args.port))
    ls.listen(16)
    while True:
        conn, _ = ls.accept()
        threading.Thread(target=sink, args=(conn, args.read_bps), daemon=True).start()


def sink(conn, read_bps):
    chunk = 4096 if read_bps else 1 << 16
    with conn:
        while True:
            data = conn.recv(chunk)
            if not data:
                return
            if read_bps:  # a slow application: the receive buffer fills up
                time.sleep(len(data) / read_bps)


def client(args):
    s = socket.socket()
    if args.sndbuf:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, args.sndbuf)
    s.settimeout(args.connect_timeout)
    s.connect((args.host, args.port))
    s.settimeout(None)
    buf = b"x" * (1 << 16)
    end = time.time() + args.seconds
    sent = 0
    while time.time() < end:
        sent += s.send(buf)
    s.close()
    print(f"sent {sent / 1e6:.1f} MB in {args.seconds}s")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="mode", required=True)
    sv = sub.add_parser("server")
    sv.add_argument("--bind", default="0.0.0.0")
    sv.add_argument("--port", type=int, default=5201)
    sv.add_argument("--rcvbuf", type=int, default=0)
    sv.add_argument("--read-bps", type=int, default=0)
    cl = sub.add_parser("client")
    cl.add_argument("--host", required=True)
    cl.add_argument("--port", type=int, default=5201)
    cl.add_argument("--seconds", type=float, default=15)
    cl.add_argument("--sndbuf", type=int, default=0)
    cl.add_argument("--connect-timeout", type=float, default=5)
    a = ap.parse_args()
    serve(a) if a.mode == "server" else client(a)
