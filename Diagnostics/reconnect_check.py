"""Instrument a short trial. The installed root watchdog owns the final rollback."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import threading
import time

app = "/Applications/Claude Guard.app/Contents/MacOS/Claude Guard"
anchor = Path("/etc/pf.anchors/com.melevate.ClaudeGuard")
config = Path("/etc/pf.conf")
wifi = "--wifi" in sys.argv
sleep = "--sleep" in sys.argv
scenario = "sleep" if sleep else "wifi" if wifi else "happ"
report_file = Path(__file__).with_name(f"{scenario}-reconnect-check.json" if sleep or wifi else "reconnect-check.json")
report = {"samples": [], "direct_samples": [], "config_before": hashlib.sha256(config.read_bytes()).hexdigest()}


def save():
    report_file.write_text(json.dumps(report, ensure_ascii=False, indent=2))


def command(*args, timeout=7):
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)


def query(option, timeout=7):
    process = command(app, option, timeout=timeout)
    return json.loads(process.stdout)


def happ(action):
    subprocess.run(["/usr/bin/open", "-g", "-b", "com.happ.www", "happ://" + action], check=True, timeout=5)


def core_pid():
    return command("/usr/bin/pgrep", "-x", "xray").stdout.strip()


def direct(family=4):
    host = {4: "1.0.0.1", 6: "2606:4700:4700::1001"}[family]
    return command("/usr/bin/nc", f"-{family}", "-n", "-z", "-G", "1", "-b", "en0", host, "443").returncode


def observe_direct(family, until):
    while not stop_probes.is_set() and time.time() < until - 2:
        started = time.time()
        code = direct(family)
        if time.time() < until:
            report["direct_samples"].append({"at": started, "family": family, "code": code})
        stop_probes.wait(0.15)


assert query("--status")["mode"] == "off", "Turn off any previous test first"
report["direct_baseline"] = {family: direct(family) for family in (4, 6)}
disconnected = False
stop_probes = threading.Event()
workers = []
try:
    report["trial"] = query("--trial-45", timeout=26)
    save()
    assert report["trial"]["mode"] == "allowed", report["trial"]
    expires = report["trial"]["trialDeadline"] + 978307200
    for family, baseline in report["direct_baseline"].items():
        if baseline == 0:
            worker = threading.Thread(target=observe_direct, args=(family, expires), daemon=True)
            worker.start()
            workers.append(worker)
    first = anchor.read_text()
    report["boot_anchor_locked_while_live_allowed"] = all((
        "block drop out quick all" in first, "pass out quick on utun" not in first,
        "load anchor" in config.read_text(),
    ))
    if not wifi and not sleep:
        report["network"] = query("--check-network", timeout=24).get("networkChecks")
    report["before_pid"] = core_pid()
    save()
    if sleep:
        command("/usr/bin/pmset", "relative", "wake", "15").check_returncode()
        command("/usr/bin/pmset", "sleepnow").check_returncode()
    elif wifi:
        # The independent timer can bring Wi-Fi up even if the script or GUI exits.
        subprocess.Popen(["/bin/sh", "-c", "/bin/sleep 8; /usr/sbin/networksetup -setairportpower en0 on"],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
        subprocess.run(["/usr/sbin/networksetup", "-setairportpower", "en0", "off"], check=True, timeout=5)
    else:
        happ("disconnect")
    disconnected = not sleep
    start = time.monotonic()
    stop = start + 5
    while time.monotonic() < stop:
        status = query("--status")
        report["samples"].append({"seconds": round(time.monotonic() - start, 2), "mode": status["mode"], "reason": status.get("reason")})
        if status["mode"] == "locked":
            break
        time.sleep(0.25)
    report["direct_while_locked_code"] = direct()
    save()
    if wifi:
        time.sleep(2)
        subprocess.run(["/usr/sbin/networksetup", "-setairportpower", "en0", "on"], check=True, timeout=5)
    elif not sleep:
        happ("connect")
    disconnected = False
    report["reconnect_requested_at"] = round(time.monotonic() - start, 2)
    while time.time() < expires - 2:
        status = query("--status")
        report["samples"].append({"seconds": round(time.monotonic() - start, 2), "mode": status["mode"], "reason": status.get("reason")})
        if status["mode"] == "allowed" and status.get("checkedAt", 0) > report["trial"]["checkedAt"]:
            report["recovered"] = status
            report["after_pid"] = core_pid()
            report["direct_after_code"] = direct()
            if (wifi or sleep) and time.time() < expires - 8:
                report["network"] = query("--check-network", timeout=24).get("networkChecks")
            break
        if status["mode"] == "off":
            break
        time.sleep(0.5)
    while time.time() < expires + 8:
        status = query("--status")
        if status["mode"] == "off":
            report["expired_automatically"] = True
            break
        time.sleep(0.4)
    save()
finally:
    stop_probes.set()
    for worker in workers:
        worker.join(timeout=2)
    if disconnected:
        if wifi:
            subprocess.run(["/usr/sbin/networksetup", "-setairportpower", "en0", "on"], timeout=5)
        else:
            happ("connect")
    report["end_status"] = query("--status")
    if report["end_status"]["mode"] != "off":
        report["end_status"] = query("--disable")
    report["config_restored"] = hashlib.sha256(config.read_bytes()).hexdigest() == report["config_before"]
    if sleep and "trial" in report:
        journal = query("--diagnostics")["reason"].split("events:\n")[-1]
        current_trial = journal.rsplit(" trial_started:", 1)[-1]
        report["recent_transition_events"] = [line for line in current_trial.splitlines() if any(
            tag in line for tag in (" sleep:", " wake:", " restored:", " trial_ended:"))]
    save()


assert report.get("boot_anchor_locked_while_live_allowed"), "The boot anchor must stay locked"
assert report.get("direct_while_locked_code") != 0, "Direct Wi-Fi access worked while locked"
assert report["direct_baseline"][4] == 0, "IPv4 positive control failed"
assert report["direct_samples"] and all(s["code"] != 0 for s in report["direct_samples"]), "Direct access worked during trial"
assert report.get("recovered", {}).get("mode") == "allowed", "The trial never recovered automatically"
assert report["recovered"]["country"] == "DE" and report["recovered"]["enabled"]
assert report.get("direct_after_code") != 0, "Direct Wi-Fi access worked after recovery"
assert report["config_restored"], "The trial did not restore the original PF configuration"
assert report.get("expired_automatically"), "The trial did not expire automatically"
if sleep:
    assert any(" sleep:" in line for line in report["recent_transition_events"]), "System sleep was not observed"
    assert any(" wake:" in line for line in report["recent_transition_events"]), "System wake was not observed"
print("Passed", scenario, "recovery")
