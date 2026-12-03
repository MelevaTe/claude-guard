"""One-shot recovery check after login on a different boot."""

import datetime
import hashlib
import json
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import time


WORK = Path(__file__).parent
APP = "/Applications/Claude Guard.app/Contents/MacOS/Claude Guard"
ANCHOR = Path("/etc/pf.anchors/com.melevate.ClaudeGuard")
CONFIG = Path("/etc/pf.conf")
JOB = Path.home() / "Library/LaunchAgents/com.melevate.ClaudeGuard.boot-test.plist"
REFERENCE_DATE = 978307200


def command(*args, timeout=5):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def query(option, timeout=5):
    return json.loads(command(APP, option, timeout=timeout).stdout)


def boot_time():
    return int(re.search(r"sec = (\d+)", command("/usr/sbin/sysctl", "-n", "kern.boottime").stdout)[1])


def config_hash():
    return hashlib.sha256(CONFIG.read_bytes()).hexdigest()


def direct():
    return command("/usr/bin/nc", "-4", "-n", "-z", "-G", "1", "-b", "en0", "1.0.0.1", "443").returncode


def arm():
    status = query("--status")
    if status["mode"] != "off" or status.get("selectedCountry") != "DE":
        raise RuntimeError("The boot test starts with Guard off and Germany selected")
    baseline = direct()
    if baseline != 0:
        raise RuntimeError("IPv4 positive control failed")
    if JOB.exists():
        raise RuntimeError("The boot test is already armed")
    JOB.parent.mkdir(parents=True, exist_ok=True)
    (WORK / "armed.json").write_text(json.dumps({
        "boot_time": boot_time(), "ipv4_baseline": baseline, "config_before": config_hash(),
    }))
    try:
        enabled = query("--enable", timeout=27)
        if enabled["mode"] != "allowed" or enabled.get("country") != "DE":
            raise RuntimeError("Guard did not confirm Germany before reboot")
        with JOB.open("xb") as file:
            plistlib.dump({
                "Label": JOB.stem,
                "ProgramArguments": ["/usr/bin/python3", str(Path(__file__).resolve())],
                "RunAtLoad": True,
                "StandardOutPath": str(WORK / "monitor.log"),
                "StandardErrorPath": str(WORK / "monitor.log"),
            }, file)
    except Exception:
        query("--disable")
        raise


def run():
    armed = json.loads((WORK / "armed.json").read_text())
    boot = boot_time()
    if boot <= armed["boot_time"]:
        return
    result = {"boot_time": boot, "start_time": time.time(), "samples": [], "ipv4_baseline": armed["ipv4_baseline"]}
    started = time.monotonic()
    try:
        anchor = ANCHOR.read_text()
        result["disk_rules_locked"] = "block drop out quick all" in anchor and not re.search(r"pass out quick on utun", anchor)
        while time.monotonic() - started < 120:
            at = round(time.time() - boot, 2)
            code = direct()
            try:
                status = query("--status")
            except (subprocess.TimeoutExpired, ValueError):
                result["samples"].append({"seconds_since_boot": at, "direct_ipv4": code, "mode": "no reply"})
                time.sleep(0.25)
                continue
            mode = status["mode"]
            result["samples"].append({"seconds_since_boot": at, "direct_ipv4": code, "mode": mode})
            checked = status.get("checkedAt", 0) + REFERENCE_DATE
            if mode == "allowed" and status.get("country") == "DE" and checked >= boot and status["rulesVerified"]:
                result["fresh_DE"] = True
                result["network"] = query("--check-network", timeout=25).get("networkChecks")
                break
            if mode == "off":
                break
            time.sleep(0.25)
        history = query("--diagnostics")["reason"].split("events:\n")[-1]
        result["events"] = []
        for line in history.splitlines():
            timestamp, _, details = line.partition(" ")
            if details.startswith(("boot_locked:", "restored:", "recovery_", "error:")):
                if datetime.datetime.fromisoformat(timestamp).timestamp() >= boot:
                    result["events"].append(line)
    finally:
        # The test is armed only from the off state. Restore it even on a failed check.
        try:
            result["end_mode"] = query("--disable")["mode"]
        except (subprocess.TimeoutExpired, ValueError):
            result["end_mode"] = "unknown"
        result["config_restored"] = config_hash() == armed["config_before"]
        (WORK / "report.json").write_text(json.dumps(result, indent=2, ensure_ascii=False))
        JOB.unlink(missing_ok=True)


if __name__ == "__main__":
    arm() if "--arm" in sys.argv else run()
