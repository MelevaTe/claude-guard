"""Measure the installed Guard at rest without changing protection or exporting raw diagnostics."""

import json
import math
from pathlib import Path
import re
import statistics
import subprocess
import time


BUNDLE = Path("/Applications/Claude Guard.app/Contents")
APP = BUNDLE / "MacOS/Claude Guard"
HELPER = BUNDLE / "Library/LaunchServices/ClaudeGuardHelper"
SERVICE = "system/com.melevate.ClaudeGuard.Helper"


def command(*args):
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          text=True, timeout=12, check=True).stdout


def process():
    service = command("/bin/launchctl", "print", SERVICE)
    pid = re.search(r"^\s*pid = (\d+)$", service, re.MULTILINE)
    if pid is None:
        raise RuntimeError("The Guard helper is not running")
    return int(pid[1]), int(command("/bin/ps", "-o", "rss=", "-p", pid[1]))


def status():
    value = json.loads(command(APP, "--status"))
    if value["mode"] != "off" or value["enabled"]:
        raise RuntimeError("This profile requires an idle Guard")
    return value["helperRevision"]


def pf_diagnostics():
    output = json.loads(command(APP, "--diagnostics"))["reason"]
    if not all(f"{section}:\n" in output for section in ("info", "root", "anchor", "interfaces", "references")):
        raise RuntimeError("The response did not contain the expected PF sections")


def happ_commands():
    pid = command("/usr/bin/pgrep", "-x", "xray").strip()
    if not pid.isdecimal():
        return {"outcome": "requires_one_xray"}
    commands = (
        ("pgrep", "/usr/bin/pgrep", "-x", "xray"),
        ("ps", "/bin/ps", "-p", pid, "-o", "comm="),
        ("route", "/sbin/route", "-n", "get", "1.1.1.1"),
        ("netstat", "/usr/sbin/netstat", "-anv", "-p", "tcp"),
    )
    return {name: timings(lambda: command(*arguments), 12) for name, *arguments in commands}


def timings(operation, count):
    durations = []
    for _ in range(count):
        start = time.perf_counter()
        operation()
        durations.append((time.perf_counter() - start) * 1_000)
    durations.sort()
    return {"samples": count, "median_ms": round(statistics.median(durations), 2),
            "p95_ms": round(durations[math.ceil(0.95 * count) - 1], 2)}


def main():
    revision = status()
    pid, initial_rss = process()
    report = {"helper_revision": revision, "status": [timings(status, 60) for _ in range(3)]}
    current_pid, status_rss = process()
    if current_pid != pid:
        raise RuntimeError("The helper restarted during status sampling")
    report["status_rss_change_kib"] = status_rss - initial_rss
    report["pf_diagnostics"] = timings(pf_diagnostics, 12)
    try:
        report["happ_pin"] = timings(lambda: command(HELPER, "--inspect-pin"), 12)
    except subprocess.CalledProcessError:
        report["happ_pin"] = {"outcome": "unavailable"}
    report["happ_commands"] = happ_commands()
    if process()[0] != pid or status() != revision:
        raise RuntimeError("The helper changed during profiling")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
