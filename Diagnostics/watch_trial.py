"""Record one manually started Guard trial without changing the network."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import time

from wifi_recovery import APPLE_EPOCH, CONFIG, query


def watch(write, start_wait):
    baseline = CONFIG.read_bytes()
    initial = query(timeout=2)
    if initial["mode"] != "off" or initial.get("enabled") is not False or initial.get("trialDeadline") is not None:
        write("preflight_rejected", reason="guard_not_off")
        return False

    start = time.monotonic()
    stop = start + start_wait
    deadline = None
    confirmed = False
    last_sample = None
    gaps = 0
    write("ready", helper_revision=initial.get("helperRevision"))
    print("Start the 45-second trial from the Claude Guard menu.", flush=True)

    while time.monotonic() < stop:
        time.sleep(0.5)
        try:
            status = query(timeout=2)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            gaps += 1
            write("status_gap", seconds=round(time.monotonic() - start, 2))
            continue

        trial = status.get("trialDeadline")
        if trial is not None and deadline is None:
            deadline = trial
            stop = time.monotonic() + 60
        if trial != deadline and trial is not None:
            write("stopped", reason="different_trial")
            return False
        if trial is None and status.get("enabled"):
            write("stopped", reason="continuous_protection")
            return False

        selected = status.get("selectedCountry")
        verified = bool(trial is not None and status["mode"] == "allowed" and status.get("rulesVerified")
                        and selected and status.get("country") == selected)
        confirmed |= verified
        sample = (status["mode"], trial is not None, verified)
        if sample != last_sample:
            write("status", seconds=round(time.monotonic() - start, 2),
                  mode=sample[0], trial_active=sample[1], exit_confirmed=sample[2])
            last_sample = sample

        if deadline is not None and trial is None and status["mode"] == "off":
            restored = CONFIG.read_bytes() == baseline
            after_deadline = time.time() >= deadline + APPLE_EPOCH
            write("result", exit_confirmed=confirmed, pf_file_restored=restored,
                  off_observed_after_deadline=after_deadline, status_gaps=gaps)
            return restored and confirmed and after_deadline

    write("timeout", trial_observed=deadline is not None, exit_confirmed=confirmed, status_gaps=gaps)
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, help="path to a new local JSONL file")
    parser.add_argument("--wait", type=int, default=90, metavar="SECONDS", help="time to wait for the trial to start")
    args = parser.parse_args()
    if not 1 <= args.wait <= 300:
        parser.error("--wait must be between 1 and 300 seconds")

    fd = os.open(args.report, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", buffering=1) as report:
        def write(event, **fields):
            report.write(json.dumps({"event": event, **fields}) + "\n")

        try:
            return 0 if watch(write, args.wait) else 1
        except KeyboardInterrupt:
            write("interrupted")
            return 130
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            write("error", category=type(error).__name__)
            return 1


if __name__ == "__main__":
    raise SystemExit(main())
