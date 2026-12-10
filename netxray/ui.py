"""Terminal UI built with rich."""
from __future__ import annotations

from collections import Counter

from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .conntrack import ConnTable
from .events import TCP_STATES

ACTIVE_S = 30.0
MAX_ROWS = 15


def _ms(us: int) -> str:
    return f"{us / 1000:.1f}" if us else "-"


def _bytes(n: int | None) -> str:
    if n is None:
        return "-"
    for unit in ("B", "K", "M"):
        if n < 1024:
            return f"{n:.0f}{unit}"
        n /= 1024
    return f"{n:.0f}G"


def render(table: ConnTable, results: dict, sticky: dict, now: float, stats: dict):
    head = Text.assemble(
        ("Network X-ray", "bold cyan"),
        f"   events/s {stats.get('eps', 0):,.0f}   connections {len(table.conns)}"
        f"   ignored(other netns) {table.ignored:,}   {stats.get('filter', '')}",
    )

    t = Table(expand=True, header_style="bold", show_lines=False)
    for col, kw in (("Connection", {"ratio": 4}), ("Proc", {}), ("State", {}),
                    ("sRTT ms", {"justify": "right"}), ("min ms", {"justify": "right"}),
                    ("cwnd", {"justify": "right"}), ("peer wnd", {"justify": "right"}),
                    ("retx/5s", {"justify": "right"}), ("drops/5s", {"justify": "right"}),
                    ("Verdict", {"ratio": 3})):
        t.add_column(col, **kw)

    rows = []
    for key, c in table.conns.items():
        if now - c.last_seen > ACTIVE_S:
            continue
        f, verdicts = results.get(key, (None, []))
        sv = sticky.get(key)
        rows.append((0 if sv else 1, -c.last_seen, c, f, sv))
    rows.sort(key=lambda r: (r[0], r[1]))
    for _, _, c, f, sv in rows[:MAX_ROWS]:
        verdict = Text("ok", style="green")
        if sv:
            v, ts = sv
            age = now - ts
            verdict = Text(v.title + (f" ({age:.0f}s ago)" if age > 2 else ""),
                           style="bold red" if v.severity == "bad" else "bold yellow")
        last = c.last
        t.add_row(
            c.name, c.comm or "-", TCP_STATES.get(c.state, "-" if not c.state else str(c.state)),
            _ms(last.srtt_us) if last else "-", _ms(c.min_rtt_us),
            str(last.cwnd) if last else "-",
            _bytes(f.min_snd_wnd) if f and f.min_snd_wnd is not None else "-",
            str(f.retx) if f else "0", str(sum(f.drops.values())) if f else "0",
            verdict,
        )

    drops = Counter()
    for ts, reason, loc, key in table.drop_log:
        if now - ts <= ACTIVE_S:
            drops[(reason, loc)] += 1
    dt = Table(expand=True, header_style="bold")
    dt.add_column("Drop reason")
    dt.add_column("Dropped in (kernel function)")
    dt.add_column("Count (30s)", justify="right")
    for (reason, loc), n in drops.most_common(8):
        dt.add_row(reason, loc, str(n))
    if not drops:
        dt.add_row("-", "no TCP drops on this host", "")

    diag = []
    for key, (v, ts) in sorted(sticky.items(), key=lambda kv: -kv[1][1]):
        c = table.conns.get(key)
        if not c:
            continue
        style = "red" if v.severity == "bad" else "yellow"
        diag.append(Text(f"{c.name}  {v.title}", style=f"bold {style}"))
        for e in v.evidence:
            diag.append(Text(f"   - {e}"))
    if not diag:
        diag = [Text("No problems detected.", style="green")]

    return Group(
        Panel(head, border_style="cyan"),
        Panel(t, title="Connections"),
        Panel(dt, title="Drops"),
        Panel(Group(*diag[:24]), title="Diagnosis"),
    )
