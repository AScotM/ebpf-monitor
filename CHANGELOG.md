# Changelog

## 3.0.0

- Refactored Python runtime and extracted the editable BCC C program.
- Changed from syscall-entry events to correlated completion events, adding
  results, errno labels, restart indications and kernel-measured durations.
- Added optional execveat/openat2 coverage and tracepoint field detection.
- Added scheduler-based exec correlation and thread-exit pending cleanup.
- Fixed the BCC lost callback signature and accepted transport padding.
- Added kernel-side UID filtering and userspace caller/path/result filters.
- Bounded name counters and added separate kernel-health telemetry.
- Added dashboard, JSON environment output and consistent JSONL statistics.
- Added private-log validation, escaped terminal controls and signal cleanup.
- Added rootless tests, documentation and Fedora smoke-test instructions.
