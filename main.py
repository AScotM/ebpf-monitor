#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Read-only Linux syscall observability with BCC and eBPF."""

from __future__ import annotations

import argparse
import ctypes
import errno
import json
import math
import os
import platform
import re
import signal
import stat
import sys
import time
from collections import Counter, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

VERSION = "3.0.0"
SCHEMA_VERSION = 3
PROGRAM_PATH = Path(__file__).resolve().with_name("monitor.bpf.c")

DEFAULT_PATTERNS = (
    "aircrack-ng", "ettercap", "hashcat", "hydra", "john",
    "masscan", "msfconsole", "nc", "netcat", "nikto", "nmap",
    "reaver", "sqlmap", "tcpdump", "tshark", "wireshark", "wpscan",
)

TRACEFS_CANDIDATES = (
    Path("/sys/kernel/tracing"),
    Path("/sys/kernel/debug/tracing"),
)

# The syscall names and IDs are shared with monitor.bpf.c.
SYSCALLS = {
    1: "execve",
    2: "execveat",
    3: "openat",
    4: "openat2",
}

HEALTH_KEYS = (
    "pending_map_failures",
    "perf_submit_failures",
    "pending_replacements",
    "pending_discarded_on_thread_exit",
)

PATH_STATES = {0: "ok", 1: "possibly_truncated", 2: "unreadable"}
FLAG_STATES = {0: "not_applicable", 1: "ok", 2: "unreadable"}
# Internal Linux restart indications, not ordinary userspace errno values.
RESTART_RESULTS = {-512, -513, -514, -516}

MAX_U32 = 2**32 - 1


class RawEvent(ctypes.Structure):
    """Fixed-width wire layout, independent of Python's integer size."""

    _fields_ = [
        ("start_ns", ctypes.c_uint64),
        ("duration_ns", ctypes.c_uint64),
        ("result", ctypes.c_int64),
        ("flags", ctypes.c_uint64),
        ("pid", ctypes.c_uint32),
        ("tid", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("ppid", ctypes.c_uint32),
        ("syscall", ctypes.c_uint32),
        ("path_state", ctypes.c_uint32),
        ("flags_state", ctypes.c_uint32),
        ("dirfd", ctypes.c_int32),
        ("comm", ctypes.c_char * 16),
        ("filename", ctypes.c_char * 256),
    ]


EVENT_SIZE = 336

if ctypes.sizeof(RawEvent) != EVENT_SIZE:
    raise RuntimeError("Unsupported userspace event ABI")


@dataclass(slots=True)
class Event:
    """One completed observed syscall (fields captured at entry)."""

    timestamp: str
    kind: str
    syscall: str
    pid: int
    tid: int
    uid: int
    ppid: int
    comm: str
    filename: str
    path_state: str
    duration_ns: int
    result: int
    status: str
    errno_name: str | None
    dirfd: int | None
    flags: int | None
    flags_state: str
    alert: str | None = None

    def payload(self) -> dict[str, Any]:
        return {"schema_version": SCHEMA_VERSION, **asdict(self)}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class KernelClock:
    """Approximate UTC mapping for kernel monotonic timestamps.

    CLOCK_MONOTONIC and wall time are sampled together at startup.
    Later wall-clock adjustments are intentionally not applied retroactively.
    """

    def __init__(self) -> None:
        before = time.monotonic_ns()
        wall = time.time_ns()
        after = time.monotonic_ns()
        self.offset_ns = wall - (before + after) // 2

    def utc(self, monotonic_ns: int) -> str:
        value = (self.offset_ns + monotonic_ns) / 1_000_000_000
        return datetime.fromtimestamp(value, timezone.utc).isoformat(
            timespec="milliseconds"
        )


def decode_bytes(value: bytes) -> str:
    return value.split(b"\0", 1)[0].decode("utf-8", errors="replace")


def result_status(result: int) -> tuple[str, str | None]:
    if result in RESTART_RESULTS:
        return "restart", None
    if result < 0:
        return "error", errno.errorcode.get(-result, f"ERRNO_{-result}")
    return "success", None


def decode_event(raw: RawEvent, clock: KernelClock) -> Event:
    syscall = SYSCALLS.get(raw.syscall)
    if syscall is None:
        raise ValueError(f"Unknown syscall ID: {raw.syscall}")

    if raw.path_state not in PATH_STATES or raw.flags_state not in FLAG_STATES:
        raise ValueError("Invalid kernel event state")

    kind = "exec" if syscall.startswith("exec") else "open"
    status, error = result_status(raw.result)

    return Event(
        timestamp=clock.utc(raw.start_ns),
        kind=kind,
        syscall=syscall,
        pid=raw.pid,
        tid=raw.tid,
        uid=raw.uid,
        ppid=raw.ppid,
        comm=decode_bytes(raw.comm),
        filename=decode_bytes(raw.filename),
        path_state=PATH_STATES[raw.path_state],
        duration_ns=raw.duration_ns,
        result=raw.result,
        status=status,
        errno_name=error,
        dirfd=None if syscall == "execve" else raw.dirfd,
        flags=raw.flags if raw.flags_state == 1 else None,
        flags_state=FLAG_STATES[raw.flags_state],
    )


# ---------------------------------------------------------------------------
# Tracepoint inspection and BPF source selection
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class Tracepoint:
    category: str
    name: str
    fields: frozenset[str]

    @property
    def qualified_name(self) -> str:
        return f"{self.category}:{self.name}"


def find_tracefs() -> Path | None:
    for root in TRACEFS_CANDIDATES:
        if (root / "events").is_dir():
            return root
    return None


def read_tracepoint(root: Path, category: str, name: str) -> Tracepoint | None:
    format_path = root / "events" / category / name / "format"
    try:
        content = format_path.read_text(encoding="utf-8")
    except OSError:
        return None

    # Tracepoint format declarations include pointers and arrays.
    fields = set()
    for declaration in re.findall(r"field:([^;]+);", content):
        match = re.search(r"([A-Za-z_]\w*)(?:\[[^]]*\])?\s*$", declaration)
        if match:
            fields.add(match.group(1))

    return Tracepoint(category, name, frozenset(fields))


ENTRY_FIELDS = {
    "execve": {"filename"},
    "execveat": {"filename", "fd", "flags"},
    "openat": {"filename", "dfd", "flags"},
    "openat2": {"filename", "dfd", "how", "usize"},
}


@dataclass(slots=True)
class TracePlan:
    syscalls: list[str]
    skipped: dict[str, str]
    sched_exec: bool
    sched_exit: bool

    def enabled_sections(self) -> set[str]:
        sections = {name.upper() for name in self.syscalls}
        if self.sched_exec:
            sections.add("SCHED_EXEC")
        if self.sched_exit:
            sections.add("SCHED_EXIT")
        return sections


def inspect_tracepoints(root: Path | None, command: str) -> TracePlan:
    if command in ("exec", "security"):
        requested = ("execve", "execveat")
    elif command == "open":
        requested = ("openat", "openat2")
    else:
        requested = tuple(ENTRY_FIELDS)

    plan = TracePlan([], {}, False, False)

    if root is None:
        plan.skipped = {name: "tracefs unavailable" for name in requested}
        return plan

    for name in requested:
        entry = read_tracepoint(root, "syscalls", f"sys_enter_{name}")
        exit_point = read_tracepoint(root, "syscalls", f"sys_exit_{name}")
        if entry is None or exit_point is None:
            plan.skipped[name] = "entry or exit tracepoint unavailable"
            continue

        missing = ENTRY_FIELDS[name] - entry.fields
        if missing:
            plan.skipped[name] = "missing entry fields: " + ", ".join(sorted(missing))
            continue
        if "ret" not in exit_point.fields:
            plan.skipped[name] = "missing exit return-value field"
            continue

        plan.syscalls.append(name)

    sched_exec = read_tracepoint(root, "sched", "sched_process_exec")
    plan.sched_exec = (
        any(name.startswith("exec") for name in plan.syscalls)
        and sched_exec is not None
        and "old_pid" in sched_exec.fields
    )
    plan.sched_exit = (
        read_tracepoint(root, "sched", "sched_process_exit") is not None
    )
    return plan


def environment_report() -> dict[str, Any]:
    kernel = platform.release()
    root = find_tracefs()
    plan = inspect_tracepoints(root, "all")

    bcc_available = False
    bcc_error = None
    try:
        from bcc import BPF  # noqa: F401
        bcc_available = True
    except Exception as exc:
        bcc_error = str(exc)

    development_candidates = (
        Path(f"/usr/src/kernels/{kernel}"),
        Path(f"/lib/modules/{kernel}/build"),
    )
    development = next(
        (str(path) for path in development_candidates if (path / "include").is_dir()),
        None,
    )

    return {
        "kind": "environment",
        "schema_version": SCHEMA_VERSION,
        "version": VERSION,
        "platform": platform.system(),
        "kernel": kernel,
        "python": platform.python_version(),
        "root": hasattr(os, "geteuid") and os.geteuid() == 0,
        "bcc": bcc_available,
        "bcc_error": bcc_error,
        "tracefs": root is not None,
        "tracefs_path": str(root) if root else None,
        "kernel_devel_path": development,
        "btf_present": Path("/sys/kernel/btf/vmlinux").is_file(),
        "bpf_filesystem_path_present": Path("/sys/fs/bpf").is_dir(),
        "syscalls": plan.syscalls,
        "skipped": plan.skipped,
        "sched_process_exec": plan.sched_exec,
        "sched_process_exit": plan.sched_exit,
    }


def print_environment(mode: str) -> None:
    report = environment_report()
    if mode == "json":
        print(json.dumps(report, indent=2))
        return

    print(f"eBPF Monitor {VERSION} | Environment")
    print("-" * 60)
    for key, value in report.items():
        if key not in ("kind", "schema_version"):
            print(f"{key:30}: {value}")
    print("\nInspection only; this does not load or verify an eBPF program.")


def build_bpf_source(
    plan: TracePlan,
    pid: int | None,
    uid: int | None,
    pending_limit: int,
    template: str | None = None,
) -> str:
    """Remove unavailable tracepoint sections before BCC sees the source.

    Disabling whole sections also avoids BCC trying to generate the
    argument structure for an absent tracepoint.
    """
    if template is None:
        template = PROGRAM_PATH.read_text(encoding="utf-8")

    if pid is not None and not 1 <= pid <= MAX_U32:
        raise ValueError("Invalid PID")
    if uid is not None and not 0 <= uid <= MAX_U32:
        raise ValueError("Invalid UID")
    if not 1 <= pending_limit <= 262144:
        raise ValueError("Invalid pending-map limit")

    enabled = plan.enabled_sections()

    def select(match: re.Match[str]) -> str:
        return match.group(2) if match.group(1) in enabled else ""

    selected = re.sub(
        r"(?ms)^#if ENABLE_([A-Z0-9_]+)\n(.*?)^#endif\n?",
        select,
        template,
    )
    if "#if ENABLE_" in selected:
        raise ValueError("Unresolved BPF source section")

    configuration = [
        f"#define FILTER_PID {int(pid is not None)}",
        f"#define TARGET_PID {pid or 0}U",
        f"#define FILTER_UID {int(uid is not None)}",
        f"#define TARGET_UID {uid or 0}U",
        f"#define PENDING_LIMIT {pending_limit}",
    ]
    return "\n".join(configuration) + "\n" + selected


# ---------------------------------------------------------------------------
# Filtering, observation labels and bounded telemetry
# ---------------------------------------------------------------------------

def load_patterns(args: argparse.Namespace) -> set[str]:
    patterns = set(DEFAULT_PATTERNS if args.command == "security" else ())
    values = list(args.pattern)

    if args.pattern_file:
        with open(args.pattern_file, encoding="utf-8") as handle:
            for line in handle:
                value = line.strip()
                if value and not value.startswith("#"):
                    values.append(value)

    for value in values:
        name = value.strip().casefold()
        if name:
            patterns.add(name)
    return patterns


def label_event(event: Event, patterns: set[str]) -> None:
    """A name match is an observation, not a verdict about intent."""
    if event.kind != "exec" or event.path_state != "ok":
        return

    basename = os.path.basename(event.filename).casefold()
    if basename and basename in patterns:
        event.alert = f"executable:{basename}"


def passes_filter(event: Event, args: argparse.Namespace) -> bool:
    if args.status != "all" and event.status != args.status:
        return False

    if args.comm and event.comm.casefold() not in args.comm:
        return False

    if args.path_prefix:
        if event.path_state == "unreadable":
            return False
        if not any(event.filename.startswith(prefix) for prefix in args.path_prefix):
            return False

    if args.command == "security" and not args.show_all and not event.alert:
        return False

    return True


class BoundedCounter:
    """Exact counts for admitted keys, plus aggregate overflow observations."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.counts: Counter[str] = Counter()
        self.overflow = 0

    def add(self, key: str) -> None:
        if key in self.counts or len(self.counts) < self.limit:
            self.counts[key] += 1
        else:
            self.overflow += 1

    def top(self, limit: int = 10) -> list[tuple[str, int]]:
        return self.counts.most_common(limit)


class Statistics:
    def __init__(self, history_size: int, counter_limit: int) -> None:
        self.history: deque[Event] = deque(maxlen=history_size)
        self.process_counts = BoundedCounter(counter_limit)
        self.alert_counts = BoundedCounter(counter_limit)
        self.syscalls: Counter[str] = Counter()
        self.statuses: Counter[str] = Counter()
        self.received = 0
        self.emitted = 0
        self.alerts = 0
        self.lost_events = 0
        self.invalid_events = 0
        self.health: dict[str, int | None] = dict.fromkeys(HEALTH_KEYS)
        self.started = time.monotonic()
        self.last_sample = self.started
        self.last_received = 0
        self.peak_sample_rate = 0.0
        self.duration_total_ns = 0
        self.duration_max_ns = 0

    def record(self, event: Event, visible: bool) -> None:
        self.received += 1
        self.syscalls[event.syscall] += 1
        self.statuses[event.status] += 1
        self.duration_total_ns += event.duration_ns
        self.duration_max_ns = max(self.duration_max_ns, event.duration_ns)
        self.process_counts.add(event.comm or "(unknown)")

        if event.alert:
            self.alerts += 1
            self.alert_counts.add(event.alert)

        if visible:
            self.emitted += 1
            self.history.append(event)

    def report(self, final: bool = False) -> dict[str, Any]:
        now = time.monotonic()
        uptime = max(now - self.started, 0.000001)
        elapsed = max(now - self.last_sample, 0.000001)
        sample_rate = (self.received - self.last_received) / elapsed
        self.peak_sample_rate = max(self.peak_sample_rate, sample_rate)
        self.last_sample = now
        self.last_received = self.received

        transport_total = self.received + self.invalid_events + self.lost_events
        return {
            "kind": "statistics",
            "schema_version": SCHEMA_VERSION,
            "timestamp": utc_now(),
            "final": final,
            "uptime_seconds": round(uptime, 3),
            "received_events": self.received,
            "emitted_events": self.emitted,
            "filtered_events": self.received - self.emitted,
            "exec_events": self.syscalls["execve"] + self.syscalls["execveat"],
            "open_events": self.syscalls["openat"] + self.syscalls["openat2"],
            "syscalls": dict(self.syscalls),
            "statuses": dict(self.statuses),
            "alerts": self.alerts,
            "lost_events": self.lost_events,
            "invalid_events": self.invalid_events,
            "reported_perf_loss_percent": (
                round(100 * self.lost_events / transport_total, 3)
                if transport_total else 0.0
            ),
            "kernel_health": dict(self.health),
            "average_events_per_second": round(self.received / uptime, 2),
            "sample_events_per_second": round(sample_rate, 2),
            "peak_sample_events_per_second": round(self.peak_sample_rate, 2),
            "average_duration_us": (
                round(self.duration_total_ns / self.received / 1000, 3)
                if self.received else 0.0
            ),
            "maximum_duration_us": round(self.duration_max_ns / 1000, 3),
            "retained_events": len(self.history),
            "top_processes": self.process_counts.top(),
            "process_counter_overflow": self.process_counts.overflow,
            "alert_patterns": self.alert_counts.top(),
            "alert_counter_overflow": self.alert_counts.overflow,
        }


# ---------------------------------------------------------------------------
# Output and dashboard
# ---------------------------------------------------------------------------

def safe_text(value: Any) -> str:
    """Prevent paths and process names from injecting terminal controls."""
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in str(value)
    )


def text_event(payload: dict[str, Any]) -> str:
    status = str(payload["status"]).upper()
    result = payload["result"]
    description = payload.get("errno_name") or str(result)
    parts = [
        f"[{payload['timestamp']}]",
        f"{payload['syscall']:<9}",
        f"{status:<7}",
        f"PID={payload['pid']:<7}",
        f"TID={payload['tid']:<7}",
        f"UID={payload['uid']:<6}",
        f"PPID={payload['ppid']:<7}",
        f"COMM={safe_text(payload['comm']):<16}",
        f"RET={description}",
        f"LAT={payload['duration_ns'] / 1000:.1f}us",
    ]
    if payload.get("dirfd") is not None:
        parts.append(f"DIRFD={payload['dirfd']}")
    if payload.get("flags") is not None:
        parts.append(f"FLAGS={payload['flags']:#x}")
    elif payload.get("flags_state") == "unreadable":
        parts.append("FLAGS=?")

    filename = safe_text(payload["filename"])
    parts.append(f"FILE={filename!s}")
    if payload["path_state"] != "ok":
        parts.append(f"PATH_STATE={payload['path_state']}")
    if payload.get("alert"):
        parts.append(f"OBSERVATION={safe_text(payload['alert'])}")
    return " ".join(parts)


def text_statistics(payload: dict[str, Any]) -> str:
    header = "Final statistics" if payload["final"] else "Statistics"
    health = payload["kernel_health"]
    lines = [
        "",
        f"eBPF Monitor | {header}",
        "-" * 66,
        f"Uptime:           {payload['uptime_seconds']:.3f} s",
        f"Received:         {payload['received_events']}",
        f"Emitted:          {payload['emitted_events']}",
        f"Filtered:         {payload['filtered_events']}",
        f"Exec / Open:      {payload['exec_events']} / {payload['open_events']}",
        f"Success / Error:  {payload['statuses'].get('success', 0)} / "
        f"{payload['statuses'].get('error', 0)}",
        f"Restarts:         {payload['statuses'].get('restart', 0)}",
        f"Observations:     {payload['alerts']}",
        f"Perf loss:        {payload['lost_events']} "
        f"({payload['reported_perf_loss_percent']:.3f}% reported)",
        f"Invalid records:  {payload['invalid_events']}",
        f"Kernel health:    " + ", ".join(
            f"{name}={value if value is not None else '?'}"
            for name, value in health.items()
        ),
        f"Rate avg / now:   {payload['average_events_per_second']:.2f} / "
        f"{payload['sample_events_per_second']:.2f} events/s",
        f"Peak sample rate: {payload['peak_sample_events_per_second']:.2f} events/s",
        f"Latency avg/max:  {payload['average_duration_us']:.3f} / "
        f"{payload['maximum_duration_us']:.3f} us",
        f"History retained: {payload['retained_events']}",
    ]
    if payload["top_processes"]:
        lines.append("Top admitted process names:")
        for name, count in payload["top_processes"]:
            lines.append(f"  {safe_text(name):20} {count:8}")
    if payload["process_counter_overflow"]:
        lines.append(
            f"Other process observations: {payload['process_counter_overflow']}"
        )
    if payload["alert_patterns"]:
        lines.append("Top observation labels:")
        for name, count in payload["alert_patterns"]:
            lines.append(f"  {safe_text(name):28} {count:8}")
    if payload["alert_counter_overflow"]:
        lines.append(f"Other labels: {payload['alert_counter_overflow']}")

    return "\n".join(lines)


def format_text(payload: dict[str, Any]) -> str:
    kind = payload["kind"]
    if kind in ("exec", "open"):
        return text_event(payload)
    if kind == "statistics":
        return text_statistics(payload)
    if kind == "lost":
        return f"[{payload['timestamp']}] PERF LOST count={payload['count']}"
    if kind == "session":
        return (
            f"eBPF Monitor {VERSION} | {payload['mode']} | "
            f"{payload['kernel']}\n"
            f"Active syscalls: {', '.join(payload['syscalls'])}\n"
            f"PID filter: {payload['pid']} | UID filter: {payload['uid']}\n"
            "Ctrl+C to stop."
        )
    return safe_text(json.dumps(payload, ensure_ascii=True))


def open_log(path: str) -> TextIO:
    """Append to a private regular file, rejecting symlinks and special files."""
    flags = (
        os.O_WRONLY | os.O_CREAT | os.O_APPEND
        | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    )
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError("Output path is not a regular file")
        if info.st_uid != os.geteuid():
            raise OSError("Output file must belong to the effective user")
        if info.st_mode & 0o077:
            raise OSError("Output file must be private (chmod 600)")
        return os.fdopen(fd, "a", encoding="utf-8", buffering=1)
    except BaseException:
        os.close(fd)
        raise


class Output:
    def __init__(
        self,
        mode: str,
        output_file: str | None,
        dashboard: bool,
        stream: TextIO | None = None,
    ) -> None:
        self.mode = mode
        self.dashboard = dashboard
        self.stream = sys.stdout if stream is None else stream
        self.handle: TextIO | None = open_log(output_file) if output_file else None

    def write(self, payload: dict[str, Any]) -> None:
        line = json.dumps(payload, ensure_ascii=True, separators=(",", ":"))

        if self.handle is not None:
            self.handle.write(line + "\n")

        if self.dashboard:
            # Dashboard refreshes separately. The optional JSONL log still
            # receives every visible event as well as session/health records.
            return

        print(
            line if self.mode == "json" else format_text(payload),
            file=self.stream,
            flush=True,
        )

    def render_dashboard(
        self, report: dict[str, Any], recent: deque[Event], session: dict[str, Any]
    ) -> None:
        if not self.dashboard:
            return

        import shutil

        width, height = shutil.get_terminal_size((120, 35))
        width = max(20, width - 1)
        title = f"eBPF Monitor {VERSION} / {session['mode'].upper()}"
        cyan = "\x1b[96m"
        dim = "\x1b[2m"
        reset = "\x1b[0m"

        lines = [
            title,
            ", ".join(session["syscalls"]) + "  |  Ctrl+C to stop",
            "-" * width,
            f"Received {report['received_events']} | Displayed {report['emitted_events']} | "
            f"Filtered {report['filtered_events']} | Lost {report['lost_events']}",
            f"Rate {report['sample_events_per_second']:.2f}/s | "
            f"Average latency {report['average_duration_us']:.2f}us | "
            f"Observations {report['alerts']}",
            f"Success {report['statuses'].get('success', 0)} | "
            f"Error {report['statuses'].get('error', 0)} | "
            f"Restart {report['statuses'].get('restart', 0)}",
            "Kernel health: " + ", ".join(
                f"{key}={value if value is not None else '?'}"
                for key, value in report["kernel_health"].items()
            ),
            "-" * width,
            "Recent visible events (newest first)",
        ]
        for event in list(reversed(recent))[:max(0, min(height - 11, 12))]:
            lines.append(
                f"{event.syscall:9} {event.status:7} {event.pid:7} "
                f"{safe_text(event.comm):16} {safe_text(event.filename)}"
            )

        print("\x1b[2J\x1b[H", end="", file=self.stream)
        for index, line in enumerate(lines[:max(1, height - 1)]):
            color = cyan if index == 0 else dim if index in (1, 2, 7) else ""
            print(color + line[:width] + reset, file=self.stream)
        self.stream.flush()

    def close(self) -> None:
        if self.handle is not None:
            self.handle.close()
            self.handle = None


# ---------------------------------------------------------------------------
# Monitor lifecycle
# ---------------------------------------------------------------------------

class Monitor:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.patterns = load_patterns(args)
        self.stats = Statistics(args.history, args.counter_limit)
        self.clock = KernelClock()
        self.output: Output | None = None
        self.bpf: Any = None
        self.running = False
        self.callback_error: Exception | None = None

    def stop(self, signum: int | None = None, frame: Any = None) -> None:
        self.running = False

    def handle_event(self, cpu: int, data: int, size: int) -> None:
        # ctypes callbacks cannot reliably propagate exceptions to the poller.
        # Save output/processing failures and raise them in the main loop.
        if self.callback_error is not None:
            return
        try:
            # Perf raw samples can include up to seven padding bytes.
            if not EVENT_SIZE <= size <= EVENT_SIZE + 7:
                self.stats.invalid_events += 1
                return

            raw = RawEvent.from_buffer_copy(ctypes.string_at(data, EVENT_SIZE))
            try:
                event = decode_event(raw, self.clock)
            except (ValueError, OverflowError, OSError):
                self.stats.invalid_events += 1
                return

            label_event(event, self.patterns)
            visible = passes_filter(event, self.args)
            self.stats.record(event, visible)
            if visible and self.output is not None:
                self.output.write(event.payload())

        except Exception as exc:
            self.callback_error = exc
            self.stop()

    def handle_lost(self, *values: int) -> None:
        """BCC Python's standard callback receives only a lost-event count.

        Accept a two-argument wrapper (CPU, count) too. CPU is only included
        in the output if it was actually provided by that implementation.
        """
        if self.callback_error is not None:
            return
        try:
            if len(values) not in (1, 2):
                raise ValueError(f"Unexpected lost callback arguments: {len(values)}")
            count = int(values[-1])
            if count < 0:
                raise ValueError("Invalid negative perf loss count")
            self.stats.lost_events += count
            payload: dict[str, Any] = {
                "kind": "lost",
                "schema_version": SCHEMA_VERSION,
                "timestamp": utc_now(),
                "count": count,
            }
            if len(values) == 2:
                payload["cpu"] = int(values[0])
            if self.output is not None:
                self.output.write(payload)
        except Exception as exc:
            self.callback_error = exc
            self.stop()

    def read_kernel_health(self) -> None:
        if self.bpf is None:
            return
        try:
            table = self.bpf["health"]
        except Exception:
            return

        for index, name in enumerate(HEALTH_KEYS):
            try:
                value = table.sum(table.Key(index))
                self.stats.health[name] = int(getattr(value, "value", value))
            except Exception:
                # Missing counters are explicitly unknown, never reported as 0.
                self.stats.health[name] = None

    def session_record(self, plan: TracePlan) -> dict[str, Any]:
        return {
            "kind": "session",
            "schema_version": SCHEMA_VERSION,
            "timestamp": utc_now(),
            "version": VERSION,
            "mode": self.args.command,
            "kernel": platform.release(),
            "syscalls": plan.syscalls,
            "skipped": plan.skipped,
            "sched_process_exec": plan.sched_exec,
            "sched_process_exit": plan.sched_exit,
            "pid": self.args.pid,
            "uid": self.args.uid,
            "status_filter": self.args.status,
            "comm_filter": self.args.comm,
            "path_prefix_filter": self.args.path_prefix,
            "perf_pages_per_cpu": self.args.pages,
            "pending_limit": self.args.pending_limit,
        }

    def run(self) -> None:
        if platform.system() != "Linux":
            raise RuntimeError("Tracing is supported on Linux only")
        if os.geteuid() != 0:
            raise RuntimeError("Root privileges are required for BCC tracing")

        try:
            from bcc import BPF
        except (ImportError, OSError) as exc:
            raise RuntimeError(
                "BCC Python bindings unavailable. Install python3-bcc and bcc."
            ) from exc

        plan = inspect_tracepoints(find_tracefs(), self.args.command)
        if not plan.syscalls:
            raise RuntimeError(
                f"No usable syscall tracepoint pairs for {self.args.command}: "
                + "; ".join(f"{key}: {value}" for key, value in plan.skipped.items())
            )
        if self.args.command == "all":
            if not any(name.startswith("exec") for name in plan.syscalls) or not any(
                name.startswith("open") for name in plan.syscalls
            ):
                raise RuntimeError("All mode requires at least one exec and one open pair")

        for syscall, reason in plan.skipped.items():
            print(f"Warning: {syscall} skipped: {reason}", file=sys.stderr)
        if any(name.startswith("exec") for name in plan.syscalls) and not plan.sched_exec:
            print(
                "Warning: sched_process_exec unavailable; exec success uses syscall exit.",
                file=sys.stderr,
            )
        if not plan.sched_exit:
            print(
                "Warning: sched_process_exit unavailable; pending cleanup is limited.",
                file=sys.stderr,
            )

        source = build_bpf_source(
            plan, self.args.pid, self.args.uid, self.args.pending_limit
        )
        self.output = Output(
            self.args.format, self.args.output, self.args.dashboard
        )

        previous_handlers: dict[int, Any] = {}
        started = False
        self.running = True

        try:
            for signum in (signal.SIGINT, signal.SIGTERM):
                previous_handlers[signum] = signal.signal(signum, self.stop)

            self.clock = KernelClock()
            self.bpf = BPF(text=source)
            self.bpf["events"].open_perf_buffer(
                self.handle_event,
                page_cnt=self.args.pages,
                lost_cb=self.handle_lost,
            )
            # BPF() attaches automatically. Startup losses before buffers are
            # ready can appear in the independent kernel-health counters.
            self.stats = Statistics(self.args.history, self.args.counter_limit)
            started = True
            session = self.session_record(plan)
            self.output.write(session)
            next_report = self.stats.started + self.args.interval
            deadline = (
                self.stats.started + self.args.duration if self.args.duration else None
            )

            while self.running:
                now = time.monotonic()
                if deadline is not None and now >= deadline:
                    break
                timeout = 200
                if deadline is not None:
                    timeout = min(timeout, max(1, math.ceil((deadline - now) * 1000)))
                if self.args.interval:
                    timeout = min(timeout, max(1, math.ceil((next_report - now) * 1000)))

                self.bpf.perf_buffer_poll(timeout=timeout)

                if self.callback_error is not None:
                    raise self.callback_error

                now = time.monotonic()
                if self.args.interval and now >= next_report:
                    self.read_kernel_health()
                    report = self.stats.report()
                    self.output.write(report)
                    self.output.render_dashboard(report, self.stats.history, session)
                    next_report = now + self.args.interval

            if self.callback_error is not None:
                raise self.callback_error

        finally:
            self.running = False
            try:
                # Do not let final reporting hide a prior error (including
                # output failures). Report only after successful startup.
                if started and sys.exc_info()[0] is None:
                    self.read_kernel_health()
                    report = self.stats.report(final=True)
                    self.output.write(report)
                    if self.args.dashboard:
                        print("\x1b[2J\x1b[H" + text_statistics(report))
            finally:
                try:
                    if self.bpf is not None:
                        self.bpf.cleanup()
                        self.bpf = None
                finally:
                    try:
                        self.output.close()
                    finally:
                        for signum, previous in previous_handlers.items():
                            signal.signal(signum, previous)


# ---------------------------------------------------------------------------
# CLI validation and entry point
# ---------------------------------------------------------------------------

def bounded_int(low: int, high: int):
    def parse(value: str) -> int:
        try:
            number = int(value)
        except ValueError as exc:
            raise argparse.ArgumentTypeError("Expected an integer") from exc
        if not low <= number <= high:
            raise argparse.ArgumentTypeError(f"Expected an integer in {low}..{high}")
        return number
    return parse


def perf_pages(value: str) -> int:
    number = bounded_int(1, 4096)(value)
    if number & (number - 1):
        raise argparse.ArgumentTypeError("Perf pages must be a power of two")
    return number


def nonnegative_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Expected a finite number") from exc
    if not math.isfinite(number) or not 0 <= number <= 1e9:
        raise argparse.ArgumentTypeError("Expected a finite value in 0..1000000000")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ebpf-monitor",
        description="Read-only Linux exec and file-open syscall observability using BCC.",
    )
    parser.add_argument("--version", action="version", version=VERSION)
    subparsers = parser.add_subparsers(dest="command", required=True)

    check = subparsers.add_parser("check", help="Inspect BCC and tracepoint availability")
    check.add_argument("--format", choices=("text", "json"), default="text")

    commands = {
        "exec": "Observe execve and execveat completions",
        "open": "Observe openat and openat2 completions",
        "all": "Observe both execution and file-open completions",
        "security": "Observe selected executable names (not threat verdicts)",
    }
    for command, description in commands.items():
        sub = subparsers.add_parser(command, help=description, description=description)
        sub.add_argument("--pid", type=bounded_int(1, MAX_U32), help="Kernel TGID filter")
        sub.add_argument("--uid", type=bounded_int(0, MAX_U32), help="Kernel UID filter")
        sub.add_argument("--comm", action="append", default=[], help="Exact caller comm, repeatable")
        sub.add_argument("--path-prefix", action="append", default=[], help="Raw path prefix, repeatable")
        sub.add_argument(
            "--status", choices=("all", "success", "error", "restart"), default="all",
            help="Filter by completion status",
        )
        sub.add_argument("--format", choices=("text", "json"), default="text")
        sub.add_argument("--output", help="Append JSONL records to a private file")
        sub.add_argument("--duration", type=nonnegative_float, default=0, help="Runtime in seconds (0: unlimited)")
        sub.add_argument("--interval", type=nonnegative_float, default=0, help="Statistics period (0: final only)")
        sub.add_argument("--history", type=bounded_int(1, 100000), default=10000, help="Retained visible events")
        sub.add_argument("--pages", type=perf_pages, default=64, help="Perf pages per CPU, power of two")
        sub.add_argument("--pending-limit", type=bounded_int(1, 262144), default=16384, help="Maximum in-flight kernel entries")
        sub.add_argument("--counter-limit", type=bounded_int(1, 100000), default=4096, help="Maximum distinct keys per counter")
        sub.add_argument("--pattern", action="append", default=[], help="Exact executable basename to label")
        sub.add_argument("--pattern-file", help="Additional executable basenames, one per line")
        sub.add_argument("--show-all", action="store_true", help="Include nonmatching execution events in security mode")
        sub.add_argument("--dashboard", action="store_true", help="Live terminal dashboard (text TTY only)")

    return parser


def parse_arguments(argv: list[str] | None = None) -> argparse.Namespace:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "check":
        return args

    args.comm = [name.casefold() for name in args.comm]
    if args.dashboard:
        if args.format != "text" or not sys.stdout.isatty():
            parser.error("--dashboard requires text output on a terminal")
        if args.interval == 0:
            args.interval = 1.0

    return args


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_arguments(argv)
        if args.command == "check":
            print_environment(args.format)
            return 0
        Monitor(args).run()
        return 0
    except BrokenPipeError:
        # Typical when the consumer of a piped stream exits early.
        return 1
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print(f"Error: {safe_text(exc)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
