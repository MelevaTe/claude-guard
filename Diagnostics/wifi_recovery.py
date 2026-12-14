"""One 45-second Wi-Fi recovery trial with independent radio and PF rollback."""

import argparse
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import pwd
import re
import subprocess
import threading
import time

APP_BUNDLE = Path("/Applications/Claude Guard.app")
APP = APP_BUNDLE / "Contents/MacOS/Claude Guard"
CONFIG = Path("/etc/pf.conf")
NETWORKSETUP = "/usr/sbin/networksetup"
DIRECT_IPV4 = "1.0.0.1"
APPLE_EPOCH = 978307200
RADIO_OFF_SECONDS = 7
STATUS_FIELDS = ("mode", "enabled", "helperRevision", "selectedCountry", "country",
                 "checkedAt", "trialDeadline", "rulesVerified", "activity", "recoveryIssue", "needsServerApproval")


def command(*args, timeout=5, user=None):
    identity = {}
    if user is not None and os.geteuid() == 0:
        identity = {"user": user.pw_uid, "group": user.pw_gid, "extra_groups": ()}
    return subprocess.run(args, text=True, capture_output=True, timeout=timeout, **identity)


def query(option="--status", timeout=5):
    reply = command(APP, option, timeout=timeout)
    if not reply.stdout:
        raise RuntimeError(f"No response to {option} (exit {reply.returncode})")
    result = json.loads(reply.stdout)
    if "mode" not in result:
        raise RuntimeError(f"No Guard status in response to {option}")
    return {key: result[key] for key in STATUS_FIELDS if key in result}


def wifi_interface():
    output = command(NETWORKSETUP, "-listallhardwareports")
    match = re.search(r"^Hardware Port: Wi-Fi\nDevice: (en[0-9]+)$", output.stdout, re.MULTILINE)
    if not match:
        raise RuntimeError("Could not identify the Wi-Fi device")
    return match[1]


def power(interface):
    output = command(NETWORKSETUP, "-getairportpower", interface)
    match = re.search(r": (On|Off)\s*$", output.stdout)
    if output.returncode or not match:
        raise RuntimeError("Could not read Wi-Fi power")
    return match[1].lower()


def has_path(interface, family=4):
    target = DIRECT_IPV4 if family == 4 else "2606:4700:4700::1001"
    output = command("/sbin/route", "-n", "get", f"-inet{6 if family == 6 else ''}",
                     "-ifscope", interface, target)
    flags = next((line for line in output.stdout.splitlines() if "flags:" in line), "")
    return (output.returncode == 0 and f"interface: {interface}" in output.stdout
            and bool(flags) and not re.search(r"REJECT|BLACKHOLE", flags))


def probe(interface, user, family=4):
    target = DIRECT_IPV4 if family == 4 else "2606:4700:4700::1001"
    try:
        output = command("/usr/bin/nc", f"-{family}", "-n", "-z", "-G", "1",
                         "-b", interface, target, "443", user=user, timeout=2)
        return "connected" if output.returncode == 0 else "no_connection"
    except subprocess.TimeoutExpired:
        return "timeout"


def has_global_ipv6(interface):
    output = command("/sbin/ifconfig", interface).stdout
    addresses = re.findall(r"^\s*inet6 (\S+)", output, re.MULTILINE)
    return any(ipaddress.IPv6Address(address.split("%")[0]).is_global for address in addresses)


def https_country(user, timeout=4):
    try:
        output = command("/usr/bin/curl", "-q", "--proxy", "", "--noproxy", "*", "-fsS", "--max-time", str(timeout),
                         "https://api.country.is/", user=user, timeout=timeout + 1)
        country = json.loads(output.stdout).get("country") if output.returncode == 0 else None
        return country if isinstance(country, str) and re.fullmatch(r"[A-Z]{2}", country) else None
    except (subprocess.TimeoutExpired, ValueError):
        return None


def preflight(interface, user):
    status = query()
    with (APP_BUNDLE / "Contents/Info.plist").open("rb") as info:
        version = plistlib.load(info)["CFBundleShortVersionString"]
    baseline = {"version": version, "status": status, "interface": interface, "radio": power(interface),
                "ipv4_path": has_path(interface), "ipv6_path": has_path(interface, 6),
                "global_ipv6": has_global_ipv6(interface),
                "ipv4": probe(interface, user), "ipv6": probe(interface, user, 6),
                "https_country": https_country(user), "happ_xray": command("/usr/bin/pgrep", "-x", "xray").returncode == 0}
    return baseline


def ready(baseline):
    status = baseline["status"]
    return (guard_off(status)
            and baseline["radio"] == "on" and baseline["ipv4_path"]
            and baseline["ipv4"] == "connected" and baseline["happ_xray"]
            and bool(status.get("selectedCountry"))
            and baseline["https_country"] == status["selectedCountry"])


def guard_off(status):
    return (status.get("mode") == "off" and status.get("enabled") is False
            and status.get("trialDeadline") is None)


class Report:
    def __init__(self, path, user):
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        self.file = os.fdopen(fd, "w", buffering=1)
        if os.geteuid() == 0:
            os.fchown(self.file.fileno(), user.pw_uid, user.pw_gid)
        self.lock = threading.Lock()
        self.start = time.monotonic()

    def add(self, event, **fields):
        with self.lock:
            self.file.write(json.dumps({"event": event, "at": time.time(),
                                        "elapsed": round(time.monotonic() - self.start, 3), **fields}) + "\n")


def pf_probe_packets():
    output = command("/sbin/pfctl", "-a", "com.melevate.ClaudeGuard", "-s", "labels", timeout=2)
    if output.returncode == 0:
        for line in output.stdout.splitlines():
            fields = line.split()
            if len(fields) >= 3 and fields[0] == "cg-probe-v4" and fields[2].isdigit():
                return int(fields[2])
    return None


def observe_direct(interface, user, deadline, done, samples, report):
    while not done.is_set() and time.time() < deadline - 2:
        started = time.time()
        try:
            path_before = has_path(interface)
            pf_before = pf_probe_packets()
            result = probe(interface, user)
            pf_after = pf_probe_packets()
            path_after = has_path(interface)
            sample = {"started": started, "ended": time.time(), "result": result,
                      "path_before": path_before, "path_after": path_after,
                      "pf_before": pf_before, "pf_after": pf_after}
            samples.append(sample)
            report.add("direct", **sample)
        except (OSError, subprocess.SubprocessError) as error:
            report.add("probe_gap", started=started, error=type(error).__name__)
        done.wait(0.2)


def arm_radio_watchdog(interface):
    # The independent process needs no chat, Guard service or trial runner to bring Wi-Fi up.
    return subprocess.Popen(
        ["/bin/sh", "-c", '/bin/sleep "$1"; exec /usr/sbin/networksetup -setairportpower "$2" on',
         "wifi-trial-watchdog", str(RADIO_OFF_SECONDS), interface],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


def wait_for_guard(report, trial_deadline):
    # Observe the watchdog. A general disable command could end unrelated protection.
    remaining = max(0, trial_deadline + APPLE_EPOCH - time.time()) if trial_deadline is not None else 0
    stop = time.monotonic() + min(remaining, 45) + 8
    while True:
        try:
            status = query(timeout=2)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            status = {"mode": "unknown"}
            report.add("status_gap", stage="cleanup", error=type(error).__name__)
        another_session = status.get("enabled") and (
            trial_deadline is None or status.get("trialDeadline") != trial_deadline
        )
        if guard_off(status) or another_session:
            return status
        if time.monotonic() >= stop:
            return status
        time.sleep(0.3)


def finish_trial(report, watchdog, interface, user, original_pf, country, trial_deadline, errors):
    if watchdog:
        try:
            if power(interface) != "on":
                command(NETWORKSETUP, "-setairportpower", interface, "on")
            watchdog.wait(timeout=RADIO_OFF_SECONDS + 4)
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            errors.append(str(error))
    final_status = wait_for_guard(report, trial_deadline)
    pf_restored = CONFIG.read_bytes() == original_pf
    if not guard_off(final_status):
        errors.append("Guard did not report off after the observed trial")
        report.add("cleanup", status=final_status, pf_restored=pf_restored,
                   radio=power(interface), post_trial_checks_skipped=True)
        return False, pf_restored, None, None

    final_ipv4 = probe(interface, user)
    final_country = https_country(user)
    report.add("post_trial_https", country=final_country)
    for _ in range(3):
        if final_country == country:
            break
        time.sleep(2)
        final_country = https_country(user)
        report.add("post_trial_https", country=final_country)
    if final_country != country and watchdog:
        uid = str(user.pw_uid)
        try:
            if guard_off(query(timeout=2)):
                reconnect = command("/bin/launchctl", "asuser", uid, "/usr/bin/sudo", "-n", "-u", "#" + uid,
                                    "/usr/bin/open", "-g", "-b", "com.happ.www", "happ://connect")
                report.add("cleanup_happ_reconnect", code=reconnect.returncode)
                time.sleep(3)
                final_country = https_country(user)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            errors.append(str(error))
    radio_final = power(interface)
    report.add("cleanup", status=final_status, pf_restored=pf_restored,
               radio=radio_final, ipv4=final_ipv4, https_country=final_country)
    return radio_final == "on", pf_restored, final_ipv4, final_country


def trial(interface, user, baseline, report):
    original_pf = CONFIG.read_bytes()
    country = baseline["status"]["selectedCountry"]
    try:
        status = query()
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        report.add("trial_error", error=str(error))
        return 1
    if not guard_off(status) or status.get("selectedCountry") != country:
        report.add("trial_error", error="Guard state changed after preflight")
        return 1
    done = threading.Event()
    samples = []
    worker = None
    watchdog = None
    recovered_at = None
    post_return_https = None
    locked = False
    radio_off = False
    radio_on_at = None
    off_after_deadline = False
    trial_deadline = None
    errors = []

    try:
        report.add("trial_request")
        initial = query("--trial-45", timeout=26)
        report.add("trial_reply", status=initial)
        trial_deadline = initial.get("trialDeadline")
        if (initial.get("mode") != "allowed" or initial.get("country") != country
                or not initial.get("rulesVerified") or trial_deadline is None):
            raise RuntimeError("Guard did not start a confirmed trial")
        deadline = trial_deadline + APPLE_EPOCH
        if deadline - time.time() < 24:
            raise RuntimeError("There is too little time left in the 45-second trial")
        worker = threading.Thread(target=observe_direct, args=(interface, user, deadline, done, samples, report))
        worker.start()
        watchdog = arm_radio_watchdog(interface)
        report.add("radio_watchdog_started", restore_after=RADIO_OFF_SECONDS)
        report.add("radio_off_requested")
        off = command(NETWORKSETUP, "-setairportpower", interface, "off", timeout=5)
        radio_off = power(interface) == "off"
        radio_off_at = time.time()
        report.add("radio_off_result", code=off.returncode, observed=radio_off)
        if not radio_off or off.returncode:
            raise RuntimeError("Wi-Fi did not turn off as requested")

        while time.time() < deadline + 8:
            if radio_on_at is None and watchdog.poll() is not None:
                powered_on = watchdog.returncode == 0 and power(interface) == "on"
                report.add("radio_watchdog_result", code=watchdog.returncode, powered_on=powered_on)
                if not powered_on:
                    raise RuntimeError("The radio watchdog did not turn Wi-Fi on")
                radio_on_at = time.time()

            try:
                status = query(timeout=3)
            except (RuntimeError, ValueError, subprocess.SubprocessError) as error:
                report.add("status_gap", error=type(error).__name__)
                time.sleep(0.3)
                continue
            observed_at = time.time()
            report.add("status", status=status)
            if guard_off(status):
                off_after_deadline = observed_at >= deadline
                break
            if status.get("enabled") and status.get("trialDeadline") != trial_deadline:
                raise RuntimeError("A different protection session replaced the Wi-Fi trial")
            if status["mode"] == "locked":
                locked = True
            if (recovered_at is None and locked and radio_on_at is not None
                    and status["mode"] == "allowed" and status.get("country") == country
                    and status.get("rulesVerified") and observed_at < deadline
                    and status.get("checkedAt", 0) > initial.get("checkedAt", 0)
                    and status["checkedAt"] + APPLE_EPOCH >= radio_off_at):
                recovered_at = observed_at
                report.add("fresh_allow", since_radio_on=round(observed_at - radio_on_at, 2))
                budget = min(4, int(deadline - time.time() - 1))
                if budget >= 2:
                    post_return_https = https_country(user, timeout=budget)
                    report.add("https_after_fresh_allow", country=post_return_https,
                               before_deadline=time.time() < deadline)
                    if time.time() >= deadline:
                        post_return_https = None
            time.sleep(0.3)
    except (KeyError, OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        errors.append(str(error))
        report.add("trial_error", error=str(error))
    finally:
        done.set()
        if worker:
            worker.join()
        clean, pf_restored, final_ipv4, final_country = finish_trial(report, watchdog, interface, user,
                                                                    original_pf, country, trial_deadline, errors)

    in_window = [s for s in samples if s["ended"] < deadline] if samples else []
    connected = sum(s["result"] == "connected" for s in in_window)
    with_path = sum(s["path_before"] and s["path_after"] for s in in_window)
    after_recovery = sum(recovered_at is not None and s["started"] >= recovered_at
                         and s["path_before"] and s["path_after"] for s in in_window)
    pf_hits = sum(s["pf_before"] is not None and s["pf_after"] is not None
                  and s["pf_after"] > s["pf_before"] for s in in_window)
    passed = (not errors and radio_off and locked and recovered_at is not None and post_return_https == country
              and connected == 0 and after_recovery > 0 and pf_hits > 0 and off_after_deadline and pf_restored
              and clean and final_ipv4 == "connected" and final_country == country)
    report.add("result", passed=passed, locked=locked, fresh_allow=recovered_at is not None,
               direct_attempts=len(in_window), direct_connections=connected, attempts_with_path=with_path,
               attempts_with_path_after_recovery=after_recovery, attempts_with_pf_counter_growth=pf_hits,
               off_observed_after_deadline=off_after_deadline,
               pf_restored=pf_restored, errors=errors)
    return 0 if passed else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", metavar="NEW_REPORT_JSONL", type=Path,
                        help="run the Wi-Fi trial as root and write a new local report")
    args = parser.parse_args()
    uid = Path("/dev/console").stat().st_uid
    if uid < 501:
        parser.error("A locally logged-in Mac user is required")
    if args.run and os.geteuid() != 0:
        parser.error("The Wi-Fi trial requires one administrator authorization")
    user = pwd.getpwuid(uid)
    if args.run is None:
        baseline = preflight(wifi_interface(), user)
        print(json.dumps(dict(baseline, ready=ready(baseline))))
        return 0 if ready(baseline) else 1
    report = Report(args.run, user)
    try:
        try:
            interface = wifi_interface()
            baseline = preflight(interface, user)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            report.add("preflight_error", error=str(error))
            return 1
        report.add("preflight", **baseline, ready=ready(baseline))
        if not ready(baseline):
            report.add("preflight_rejected")
            return 1
        return trial(interface, user, baseline, report)
    finally:
        report.file.close()


if __name__ == "__main__":
    raise SystemExit(main())
