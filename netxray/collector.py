"""Loads the BPF program with BCC and turns ring-buffer records into Events."""
from __future__ import annotations

import ctypes
import os
import shlex
from pathlib import Path

from .events import Event, RawEvent, load_drop_reasons

BPF_SRC = Path(__file__).parent / "bpf" / "netxray.bpf.c"
RST_FORMAT = "/sys/kernel/tracing/events/tcp/tcp_send_reset/format"


def host_netns_inum() -> int:
    # Same number the kernel keeps in struct net -> ns.inum.
    return os.stat("/proc/self/ns/net").st_ino


def _cflags(extra: list[str]) -> list[str]:
    flags = list(extra)
    try:
        if "saddr[28]" in Path(RST_FORMAT).read_text():
            flags.append("-DRST_SOCKADDR")    # kernel 6.10+ layout of tcp_send_reset
    except OSError:
        pass
    flags += shlex.split(os.environ.get("NETXRAY_CFLAGS", ""))
    return flags


class Collector:
    def __init__(self, port: int = 0, all_netns: bool = False, cflags: list[str] | None = None):
        from bcc import BPF   # imported here so the rest of the package works without BCC

        # Compiling: BCC runs clang on the C source against the kernel headers
        # in /lib/modules/$(uname -r)/build, then the verifier checks every
        # program before it is attached. TRACEPOINT_PROBE() programs are
        # attached automatically by name.
        self.bpf = BPF(src_file=str(BPF_SRC).encode(), cflags=_cflags(cflags or []))

        cfg = self.bpf["config"]
        leaf = cfg.Leaf()
        leaf.netns = 0 if all_netns else host_netns_inum()
        leaf.port = port
        cfg[ctypes.c_int(0)] = leaf

        self.reasons = load_drop_reasons()
        self._ksyms: dict[int, str] = {}
        self.pending: list[Event] = []
        self.lost = 0
        self.bpf["events"].open_ring_buffer(self._on_event)

    def _ksym(self, addr: int) -> str:
        # `location` is a return address inside the dropping function; ksym()
        # resolves it against /proc/kallsyms, e.g. 0xffffffff81a2b3c4 -> nf_hook_slow
        name = self._ksyms.get(addr)
        if name is None:
            try:
                name = self.bpf.ksym(addr).decode(errors="replace")
            except Exception:
                name = hex(addr)
            self._ksyms[addr] = name
        return name

    def _on_event(self, ctx, data, size):
        raw = ctypes.cast(data, ctypes.POINTER(RawEvent)).contents
        self.pending.append(Event.from_raw(raw, self.reasons, self._ksym))

    def poll(self, timeout_ms: int = 100) -> list[Event]:
        self.bpf.ring_buffer_poll(timeout_ms)
        out, self.pending = self.pending, []
        return out
