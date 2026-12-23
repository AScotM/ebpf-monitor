# SPDX-License-Identifier: GPL-3.0-only
"""Unit and simulated lifecycle tests. No root, BCC or tracefs required."""

import contextlib
import ctypes
import io
import json
import os
import signal
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest.mock import patch

import main


def make_raw(
    syscall=1, result=0, filename=b"/usr/bin/nmap", path_state=0, flags_state=0
):
    raw = main.RawEvent()
    raw.start_ns = time.monotonic_ns()
    raw.duration_ns = 12000
    raw.result = result
    raw.flags = 0x8000000000000000
    raw.pid = 20
    raw.tid = 21
    raw.uid = 0
    raw.ppid = 10
    raw.syscall = syscall
    raw.path_state = path_state
    raw.flags_state = flags_state
    raw.dirfd = -100
    raw.comm = b"test"
    raw.filename = filename
    return raw


def fake_tracepoint(root, category, name, fields):
    path = root / "events" / category / name / "format"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "\n".join(f"field:{field}; offset:16; size:8; signed:0;" for field in fields),
        encoding="utf-8",
    )


class ArgumentTests(unittest.TestCase):
    def assert_rejected(self, argv):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as result:
                main.parse_arguments(argv)
        self.assertEqual(result.exception.code, 2)

    def test_uid_zero_and_pid_range(self):
        args = main.parse_arguments(["all", "--uid", "0", "--pid", "123"])
        self.assertEqual(args.uid, 0)
        self.assertEqual(args.pid, 123)
        self.assert_rejected(["exec", "--pid", "0"])
        self.assert_rejected(["exec", "--uid", "-1"])

    def test_power_of_two(self):
        self.assertEqual(main.parse_arguments(["open", "--pages", "128"]).pages, 128)
        self.assert_rejected(["open", "--pages", "3"])
        self.assert_rejected(["open", "--pages", "8192"])

    def test_nonfinite_and_negative_duration(self):
        for value in ("nan", "inf", "-1", "1e100"):
            self.assert_rejected(["exec", "--duration", value])

    def test_dashboard_requires_text_tty(self):
        self.assert_rejected(["exec", "--dashboard", "--format", "json"])
        with patch("sys.stdout", new=io.StringIO()):
            self.assert_rejected(["exec", "--dashboard"])

    def test_dashboard_default_interval(self):
        with patch("sys.stdout.isatty", return_value=True):
            args = main.parse_arguments(["all", "--dashboard"])
        self.assertEqual(args.interval, 1)


class WireTests(unittest.TestCase):
    def test_structure_layout(self):
        self.assertEqual(ctypes.sizeof(main.RawEvent), 336)
        self.assertEqual(main.RawEvent.result.offset, 16)
        self.assertEqual(main.RawEvent.pid.offset, 32)
        self.assertEqual(main.RawEvent.comm.offset, 64)
        self.assertEqual(main.RawEvent.filename.offset, 80)

    def test_execution_failure(self):
        event = main.decode_event(make_raw(result=-2), main.KernelClock())
        self.assertEqual(event.status, "error")
        self.assertEqual(event.errno_name, "ENOENT")
        self.assertEqual(event.kind, "exec")
        self.assertIsNone(event.dirfd)

    def test_open_result_and_unsigned_flags(self):
        event = main.decode_event(
            make_raw(syscall=4, result=8, flags_state=1), main.KernelClock()
        )
        self.assertEqual(event.status, "success")
        self.assertEqual(event.flags, 0x8000000000000000)
        self.assertEqual(event.result, 8)
        self.assertEqual(event.dirfd, -100)

    def test_restart_not_errno(self):
        event = main.decode_event(make_raw(result=-512), main.KernelClock())
        self.assertEqual(event.status, "restart")
        self.assertIsNone(event.errno_name)

    def test_invalid_wire_states(self):
        for raw in (make_raw(syscall=9), make_raw(path_state=9), make_raw(flags_state=9)):
            with self.assertRaises(ValueError):
                main.decode_event(raw, main.KernelClock())

    def test_timestamp_conversion(self):
        clock = main.KernelClock()
        clock.offset_ns = 0
        self.assertEqual(clock.utc(0), "1970-01-01T00:00:00.000+00:00")


class PlanTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        fake_tracepoint(self.root, "syscalls", "sys_enter_execve", ["const char * filename"])
        fake_tracepoint(self.root, "syscalls", "sys_exit_execve", ["long ret"])
        fake_tracepoint(
            self.root, "syscalls", "sys_enter_openat2",
            ["int dfd", "const char *filename", "struct open_how *how", "size_t usize"],
        )
        fake_tracepoint(self.root, "syscalls", "sys_exit_openat2", ["long ret"])
        fake_tracepoint(self.root, "sched", "sched_process_exec", ["pid_t old_pid"])
        fake_tracepoint(self.root, "sched", "sched_process_exit", ["pid_t pid", "char comm[16]"])

    def test_discovery_and_optional_pairs(self):
        plan = main.inspect_tracepoints(self.root, "all")
        self.assertEqual(plan.syscalls, ["execve", "openat2"])
        self.assertIn("execveat", plan.skipped)
        self.assertIn("openat", plan.skipped)
        self.assertTrue(plan.sched_exec)
        self.assertTrue(plan.sched_exit)

    def test_missing_fields_disable_pair(self):
        fake_tracepoint(self.root, "syscalls", "sys_enter_openat2", ["int dfd"])
        plan = main.inspect_tracepoints(self.root, "open")
        self.assertEqual(plan.syscalls, [])
        self.assertIn("missing entry fields", plan.skipped["openat2"])

    def test_exec_only_source_selection(self):
        plan = main.inspect_tracepoints(self.root, "exec")
        code = main.build_bpf_source(plan, 25, 0, 100)
        self.assertIn("#define TARGET_PID 25U", code)
        self.assertIn("#define FILTER_UID 1", code)
        self.assertIn("#define TARGET_UID 0U", code)
        self.assertIn("TRACEPOINT_PROBE(syscalls, sys_enter_execve)", code)
        self.assertNotIn("TRACEPOINT_PROBE(syscalls, sys_enter_openat2)", code)
        self.assertNotIn("TRACEPOINT_PROBE(syscalls, sys_enter_execveat)", code)
        self.assertIn("TRACEPOINT_PROBE(sched, sched_process_exec)", code)
        self.assertNotIn("#if ENABLE_", code)

    def test_open_only_source(self):
        plan = main.inspect_tracepoints(self.root, "open")
        code = main.build_bpf_source(plan, None, None, 100)
        self.assertIn("TRACEPOINT_PROBE(syscalls, sys_enter_openat2)", code)
        self.assertNotIn("TRACEPOINT_PROBE(sched, sched_process_exec)", code)
        self.assertNotIn("TRACEPOINT_PROBE(syscalls, sys_enter_execve)", code)

    def test_unavailable_tracefs(self):
        plan = main.inspect_tracepoints(None, "exec")
        self.assertEqual(plan.syscalls, [])
        self.assertFalse(plan.sched_exec)


class FilteringTests(unittest.TestCase):
    def test_label_only_exact_exec_basename(self):
        args = main.parse_arguments(["security"])
        patterns = main.load_patterns(args)
        event = main.decode_event(make_raw(filename=b"/sbin/NMAP"), main.KernelClock())
        main.label_event(event, patterns)
        self.assertEqual(event.alert, "executable:nmap")
        self.assertTrue(main.passes_filter(event, args))

        for raw in (
            make_raw(filename=b"/sbin/nmap-wrapper"),
            make_raw(filename=b"/sbin/nmap", syscall=3),
            make_raw(filename=b"/sbin/nmap", path_state=1),
        ):
            event = main.decode_event(raw, main.KernelClock())
            main.label_event(event, patterns)
            self.assertIsNone(event.alert)
            self.assertFalse(main.passes_filter(event, args))

    def test_combined_filters(self):
        args = main.parse_arguments(
            ["exec", "--status", "error", "--comm", "TEST", "--path-prefix", "/usr/"]
        )
        event = main.decode_event(make_raw(result=-2), main.KernelClock())
        self.assertTrue(main.passes_filter(event, args))
        event.status = "success"
        self.assertFalse(main.passes_filter(event, args))

    def test_pattern_file_comments(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / "patterns"
            p.write_text("# comment\n\n Example \n")
            args = main.parse_arguments(["exec", "--pattern-file", str(p)])
            self.assertEqual(main.load_patterns(args), {"example"})


class StatisticsTests(unittest.TestCase):
    def test_bounds_and_filtered_event_accounting(self):
        statistics = main.Statistics(history_size=2, counter_limit=1)
        for index in range(5):
            event = main.decode_event(make_raw(), main.KernelClock())
            event.comm = f"caller-{index}"
            statistics.record(event, visible=index != 0)

        report = statistics.report()
        self.assertEqual(report["received_events"], 5)
        self.assertEqual(report["emitted_events"], 4)
        self.assertEqual(report["filtered_events"], 1)
        self.assertEqual(report["retained_events"], 2)
        self.assertEqual(report["process_counter_overflow"], 4)
        self.assertEqual(report["top_processes"], [("caller-0", 1)])

    def test_loss_denominator_excludes_kernel_health(self):
        statistics = main.Statistics(1, 1)
        statistics.lost_events = 2
        statistics.invalid_events = 1
        statistics.record(main.decode_event(make_raw(), main.KernelClock()), True)
        statistics.health["perf_submit_failures"] = 100
        report = statistics.report()
        self.assertEqual(report["reported_perf_loss_percent"], 50.0)


class OutputTests(unittest.TestCase):
    def test_jsonl_statistics_in_text_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "events.jsonl")
            stream = io.StringIO()
            output = main.Output("text", path, False, stream=stream)
            try:
                output.write(main.Statistics(1, 1).report(final=True))
            finally:
                output.close()
            record = json.loads(Path(path).read_text())
            self.assertEqual(record["kind"], "statistics")
            self.assertTrue(record["final"])
            self.assertIn("Final statistics", stream.getvalue())
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_log_refuses_symlink_and_insecure_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "target"
            target.write_text("")
            target.chmod(0o644)
            link = Path(directory) / "link"
            link.symlink_to(target)
            with self.assertRaises(OSError):
                main.open_log(str(target))
            with self.assertRaises(OSError):
                main.open_log(str(link))

    def test_terminal_control_characters_escaped(self):
        event = main.decode_event(make_raw(filename=b"/tmp/\x1b[2J\n"), main.KernelClock())
        line = main.text_event(event.payload())
        self.assertNotIn("\x1b", line)
        self.assertNotIn("\n", line)
        self.assertIn("\\x1b", line)


class CallbackTests(unittest.TestCase):
    def test_single_argument_bcc_loss_callback_and_compatibility(self):
        monitor = main.Monitor(main.parse_arguments(["exec"]))
        stream = io.StringIO()
        monitor.output = main.Output("json", None, False, stream=stream)
        monitor.handle_lost(7)
        monitor.handle_lost(3, 5)
        self.assertEqual(monitor.stats.lost_events, 12)
        records = [json.loads(line) for line in stream.getvalue().splitlines()]
        self.assertNotIn("cpu", records[0])
        self.assertEqual(records[1]["cpu"], 3)
        self.assertIsNone(monitor.callback_error)

    def test_perf_padding_and_short_record(self):
        monitor = main.Monitor(main.parse_arguments(["all"]))
        raw = make_raw()
        monitor.handle_event(0, ctypes.addressof(raw), main.EVENT_SIZE - 1)
        monitor.handle_event(0, ctypes.addressof(raw), main.EVENT_SIZE + 4)
        self.assertEqual(monitor.stats.invalid_events, 1)
        self.assertEqual(monitor.stats.received, 1)

    def test_callback_output_error_stops_monitor(self):
        monitor = main.Monitor(main.parse_arguments(["all"]))
        monitor.running = True
        monitor.output = main.Output("json", None, False, stream=io.StringIO())
        with patch.object(monitor.output, "write", side_effect=OSError("disk full")):
            monitor.handle_lost(5)
        self.assertIsInstance(monitor.callback_error, OSError)
        self.assertFalse(monitor.running)


class LifecycleTests(unittest.TestCase):
    def test_simulated_bcc_run_cleanup_and_signal_restore(self):
        args = main.parse_arguments(["exec", "--format", "json", "--duration", "1"])
        monitor = main.Monitor(args)
        plan = main.TracePlan(["execve"], {}, True, True)
        original_sigint = signal.getsignal(signal.SIGINT)
        original_sigterm = signal.getsignal(signal.SIGTERM)
        instances = []

        class FakeTable:
            Key = ctypes.c_int

            def sum(self, key):
                return ctypes.c_ulonglong(key.value)

            def open_perf_buffer(self, callback, page_cnt, lost_cb):
                self.callback = callback
                self.lost_cb = lost_cb

        class FakeBPF:
            def __init__(self, text):
                self.table = FakeTable()
                self.cleaned = False
                instances.append(self)

            def __getitem__(self, key):
                return self.table

            def perf_buffer_poll(self, timeout):
                raw = make_raw()
                self.table.callback(0, ctypes.addressof(raw), main.EVENT_SIZE)
                self.table.lost_cb(3)
                monitor.stop()

            def cleanup(self):
                self.cleaned = True

        module = types.SimpleNamespace(BPF=FakeBPF)
        stream = io.StringIO()
        with (
            patch.dict(sys.modules, {"bcc": module}),
            patch("main.os.geteuid", return_value=0),
            patch("main.inspect_tracepoints", return_value=plan),
            contextlib.redirect_stdout(stream),
        ):
            monitor.run()

        records = [json.loads(line) for line in stream.getvalue().splitlines()]
        self.assertEqual([item["kind"] for item in records], [
            "session", "exec", "lost", "statistics",
        ])
        self.assertEqual(records[-1]["lost_events"], 3)
        self.assertEqual(records[-1]["kernel_health"]["perf_submit_failures"], 1)
        self.assertTrue(instances[0].cleaned)
        self.assertEqual(signal.getsignal(signal.SIGINT), original_sigint)
        self.assertEqual(signal.getsignal(signal.SIGTERM), original_sigterm)


if __name__ == "__main__":
    unittest.main()
