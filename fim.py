#!/usr/bin/env python3
"""
fim.py - File Integrity Monitor (FIM)
=====================================

A dependency-free File Integrity Monitor for Linux, built on the Python 3
standard library only.

How it works
------------
1. ``--init``   walks a directory tree, hashes every regular file with SHA-256
                and stores the trusted snapshot in ``baseline.json``.
2. ``--monitor`` re-hashes the tree every N seconds and compares the live
                snapshot with the baseline. Any difference is reported as one
                of three security events:

                    [ALERT - MODIFIED]  hash changed
                    [ALERT - CREATED]   file is new
                    [ALERT - DELETED]   file is gone

                Alerts are colour-coded on the terminal and appended to
                ``fim_alerts.log`` in plain text with timestamps.

Usage
-----
    python3 fim.py --init
    python3 fim.py --monitor
    python3 fim.py --init    --dir /etc --interval 5
    python3 fim.py --monitor --dir /etc --interval 5

Exit codes: 0 = success, 1 = runtime error, 2 = invalid arguments.

Author:  <your name>
License: MIT
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from datetime import datetime

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
DEFAULT_TARGET_DIR = "./monitored_files"
DEFAULT_INTERVAL = 2.0
BASELINE_FILE = "baseline.json"
LOG_FILE = "fim_alerts.log"
CHUNK_SIZE = 4096  # 4 KiB reads: flat memory use even on multi-gigabyte files

# ANSI escape codes. They render in any Linux terminal, tmux pane or SSH session.
RED = "\033[91m"     # deleted / modified
YELLOW = "\033[93m"  # created
GREEN = "\033[92m"   # informational
RESET = "\033[0m"


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def timestamp() -> str:
    """Return the current local time formatted as YYYY-MM-DD HH:MM:SS."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def calculate_sha256(filepath: str):
    """Return the lowercase hex SHA-256 digest of *filepath*, or None.

    The file is opened in binary mode and streamed in 4096-byte chunks, so a
    file of any size can be hashed without loading it into memory.

    PermissionError and FileNotFoundError are handled gracefully: an
    unreadable or vanishing file must never crash a security monitor.
    """
    sha256 = hashlib.sha256()
    try:
        with open(filepath, "rb") as handle:
            for chunk in iter(lambda: handle.read(CHUNK_SIZE), b""):
                sha256.update(chunk)
    except PermissionError:
        print(f"{YELLOW}[WARNING]{RESET} permission denied, skipping: {filepath}",
              file=sys.stderr)
        return None
    except FileNotFoundError:
        # The file was removed between os.walk() and open(). Report it on the
        # next scan instead of dying here.
        return None
    except OSError as exc:
        print(f"{YELLOW}[WARNING]{RESET} cannot read {filepath}: {exc}",
              file=sys.stderr)
        return None
    return sha256.hexdigest()


def scan_directory(directory: str) -> dict:
    """Recursively hash every regular file under *directory*.

    Returns a dictionary mapping {relative_filepath: sha256_hex}. Relative
    paths (via os.path.relpath) keep baselines clean and portable: the baseline
    does not depend on where the tree is mounted.
    """
    snapshot = {}
    for root, _dirnames, filenames in os.walk(directory):
        for filename in sorted(filenames):
            absolute_path = os.path.join(root, filename)
            if not os.path.isfile(absolute_path):
                # Skip broken symlinks, FIFOs, sockets and device nodes.
                continue
            relative_path = os.path.relpath(absolute_path, directory)
            digest = calculate_sha256(absolute_path)
            if digest is not None:
                snapshot[relative_path] = digest
    return snapshot


def log_event(message: str, log_path: str) -> None:
    """Append a plain-text, timestamped line to the alert log."""
    try:
        with open(log_path, "a", encoding="utf-8") as handle:
            handle.write(f"[{timestamp()}] {message}\n")
    except OSError as exc:
        print(f"{RED}[ERROR]{RESET} cannot write to {log_path}: {exc}",
              file=sys.stderr)


def emit_alert(kind: str, relative_path: str, detail: str,
               colour: str, log_path: str) -> None:
    """Print one colour-coded alert and mirror it to the log file."""
    message = f"[ALERT - {kind}] {relative_path}{detail}"
    print(f"{colour}{message}{RESET}", flush=True)
    log_event(message, log_path)


# --------------------------------------------------------------------------- #
# Baseline mode (--init)
# --------------------------------------------------------------------------- #
def init_baseline(directory: str, baseline_path: str) -> int:
    """Scan *directory* and write the trusted snapshot to *baseline_path*."""
    if not os.path.isdir(directory):
        print(f"{RED}[ERROR]{RESET} target directory does not exist: {directory}",
              file=sys.stderr)
        return 1

    snapshot = scan_directory(directory)

    try:
        with open(baseline_path, "w", encoding="utf-8") as handle:
            json.dump(snapshot, handle, indent=4, sort_keys=True)
            handle.write("\n")
    except OSError as exc:
        print(f"{RED}[ERROR]{RESET} cannot write baseline: {exc}", file=sys.stderr)
        return 1

    print(f"{GREEN}[INFO]{RESET} [{timestamp()}] baseline created: "
          f"{os.path.abspath(baseline_path)}")
    print(f"{GREEN}[INFO]{RESET} {len(snapshot)} file(s) indexed in "
          f"{os.path.abspath(directory)}")
    return 0


# --------------------------------------------------------------------------- #
# Monitoring mode (--monitor)
# --------------------------------------------------------------------------- #
def monitor(directory: str, interval: float,
            baseline_path: str, log_path: str) -> int:
    """Continuously compare the live directory against the baseline."""
    if not os.path.isfile(baseline_path):
        print(f"{RED}[ERROR]{RESET} baseline not found: {baseline_path}",
              file=sys.stderr)
        print(f"{YELLOW}[HINT]{RESET} run 'python3 fim.py --init' first to create it.",
              file=sys.stderr)
        return 1

    try:
        with open(baseline_path, "r", encoding="utf-8") as handle:
            baseline = json.load(handle)
    except (OSError, ValueError) as exc:
        print(f"{RED}[ERROR]{RESET} baseline is unreadable or corrupt ({exc}). "
              f"Re-run 'python3 fim.py --init'.", file=sys.stderr)
        return 1

    if not isinstance(baseline, dict):
        print(f"{RED}[ERROR]{RESET} baseline format is invalid; re-run --init.",
              file=sys.stderr)
        return 1

    if not os.path.isdir(directory):
        print(f"{RED}[ERROR]{RESET} target directory does not exist: {directory}",
              file=sys.stderr)
        return 1

    # In-memory reference state, seeded from the trusted baseline.
    reference = dict(baseline)

    print(f"{GREEN}[INFO]{RESET} FIM active - protecting "
          f"{os.path.abspath(directory)}")
    print(f"{GREEN}[INFO]{RESET} {len(reference)} baseline file(s), "
          f"scan interval {interval:g}s. Press Ctrl+C to stop.")
    log_event(f"[INFO] monitoring started on {directory} "
              f"(interval={interval:g}s, {len(reference)} baseline file(s))",
              log_path)

    try:
        while True:
            live = scan_directory(directory)

            # 1) MODIFIED - present in both, digest differs.
            for path in sorted(set(reference) & set(live)):
                if reference[path] != live[path]:
                    detail = (f"  {reference[path][:12]}... -> {live[path][:12]}...")
                    emit_alert("MODIFIED", path, detail, RED, log_path)

            # 2) CREATED - in the live scan but not in the reference state.
            for path in sorted(set(live) - set(reference)):
                detail = f"  sha256={live[path][:12]}..."
                emit_alert("CREATED", path, detail, YELLOW, log_path)

            # 3) DELETED - in the reference state but gone from the live scan.
            for path in sorted(set(reference) - set(live)):
                emit_alert("DELETED", path, "  file no longer present",
                           RED, log_path)

            # Anti-spam state tracking: adopt the live snapshot as the new
            # reference. Each anomaly is therefore reported exactly once; any
            # *further* modification produces a fresh alert.
            reference = live

            time.sleep(interval)
    except KeyboardInterrupt:
        # Shutdown is guarded as well: a user mashing Ctrl+C must never see a
        # traceback from the cleanup path.
        try:
            stopped_at = timestamp()
            print(f"\n{GREEN}[INFO]{RESET} monitoring stopped by user at {stopped_at}")
            log_event("[INFO] monitoring stopped by user", log_path)
        except KeyboardInterrupt:
            print("", flush=True)
        return 0


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def parse_args(argv=None) -> argparse.Namespace:
    """Build and parse the command line interface."""
    parser = argparse.ArgumentParser(
        prog="fim.py",
        description="File Integrity Monitor - detect file tampering using "
                    "SHA-256 baselines (standard library only).",
        epilog="example: python3 fim.py --init && python3 fim.py --monitor "
               "--interval 2",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--init", action="store_true",
                      help="scan the target directory and write baseline.json")
    mode.add_argument("--monitor", action="store_true",
                      help="continuously compare the target directory with "
                           "baseline.json")
    parser.add_argument("--dir", default=DEFAULT_TARGET_DIR,
                        metavar="PATH",
                        help=f"directory to protect (default: {DEFAULT_TARGET_DIR})")
    parser.add_argument("--interval", type=float, default=DEFAULT_INTERVAL,
                        metavar="SECONDS",
                        help=f"scan interval in seconds (default: {DEFAULT_INTERVAL:g})")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)

    if args.interval <= 0:
        print(f"{RED}[ERROR]{RESET} --interval must be a positive number of seconds.",
              file=sys.stderr)
        return 2

    target_directory = os.path.abspath(os.path.expanduser(args.dir))
    baseline_path = os.path.abspath(BASELINE_FILE)
    log_path = os.path.abspath(LOG_FILE)

    if args.init:
        return init_baseline(target_directory, baseline_path)
    return monitor(target_directory, args.interval, baseline_path, log_path)


if __name__ == "__main__":
    sys.exit(main())
