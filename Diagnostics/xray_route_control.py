"""Check which Xray log records distinguish an HTTPS response from a TLS stall."""

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
from threading import Event
import time


XRAY = Path("/Applications/Happ.app/Contents/MacOS/core/xray")
HOST = "127.0.0.1"


def wait_for_proxy(process, port):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and process.poll() is None:
        try:
            with socket.create_connection((HOST, port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("The loopback Xray proxy did not start")


def serve(listener, tls, probe_finished):
    listener.settimeout(8)
    connection, peer = listener.accept()
    with connection:
        connection.settimeout(5)
        if tls is None:
            # Receive a TLS handshake record and keep the TCP socket open until curl times out.
            if connection.recv(1) != b"\x16":
                raise RuntimeError("The stall fixture did not receive a TLS handshake")
            probe_finished.wait(timeout=5)
        else:
            with tls.wrap_socket(connection, server_side=True) as secure:
                with secure.makefile("rb") as request:
                    while request.readline() not in (b"\r\n", b""):
                        pass
                secure.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
    return peer[1]


def probe(proxy_port, target_port, certificate):
    result = subprocess.run([
        "/usr/bin/curl", "-q", "--silent", "--proxy", f"http://{HOST}:{proxy_port}",
        "--noproxy", "", "--cacert", str(certificate), "--max-time", "2", "--output", "/dev/null",
        "--write-out", "%{local_port} %{http_connect} %{http_code} %{time_appconnect}",
        f"https://{HOST}:{target_port}/",
    ], capture_output=True, text=True, timeout=4)
    client_port, connect, http, tls_time = result.stdout.split()
    return int(client_port), (result.returncode, int(connect), float(tls_time) > 0, int(http))


def log_evidence(directory, client_port, target_port, upstream_source_port):
    target = f"{HOST}:{target_port}"
    access = (directory / "access.log").read_text().splitlines()
    debug = (directory / "debug.log").read_text().splitlines()
    matches = [line for line in access if f"from {HOST}:{client_port} accepted //{target} " in line]
    request_ids = {
        match[1] for line in debug
        if (match := re.search(r"\[(\d+)\] app/dispatcher: taking detour \[loopback-out\] for \[tcp:"
                               + re.escape(target) + r"\]", line))
    }
    return {
        "accepted_with_outbound": len(matches) == 1 and "[local-http -> loopback-out]" in matches[0],
        "dial_with_observed_endpoints": len(request_ids) == 1 and any(
            f"[{request_id}] proxy/freedom: connection opened to tcp:{target}, "
            f"local endpoint {HOST}:{upstream_source_port}, remote endpoint {target}" in line
            for request_id in request_ids for line in debug
        ),
    }


def run_control(directory):
    # Guard identifies the live HAPP core by process name. Give the fixture a separate name.
    binary = directory / "xray-control"
    shutil.copy2(XRAY, binary)
    certificate = directory / "cert.pem"
    key = directory / "key.pem"
    subprocess.run([
        "/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
        "-keyout", str(key), "-out", str(certificate),
    ], check=True, capture_output=True, timeout=10)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(certificate, key)

    with socket.socket() as https, socket.socket() as stall:
        for listener in (https, stall):
            listener.bind((HOST, 0))
            listener.listen(1)
        https_port = https.getsockname()[1]
        stall_port = stall.getsockname()[1]
        with socket.socket() as reserve:
            reserve.bind((HOST, 0))
            proxy_port = reserve.getsockname()[1]
        config = directory / "config.json"
        config.write_text(json.dumps({
            "log": {"access": str(directory / "access.log"), "error": str(directory / "debug.log"),
                    "loglevel": "debug"},
            "inbounds": [{"listen": HOST, "port": proxy_port, "protocol": "http", "tag": "local-http"}],
            "outbounds": [{"protocol": "blackhole"}, {"protocol": "freedom", "tag": "loopback-out"}],
            "routing": {"rules": [{"ip": [HOST], "port": f"{https_port},{stall_port}", "network": "tcp",
                                   "outboundTag": "loopback-out"}]},
        }))

        with (directory / "startup.log").open("wb") as startup:
            process = subprocess.Popen([binary, "run", "-c", config], stdin=subprocess.DEVNULL,
                                       stdout=startup, stderr=subprocess.STDOUT)
            try:
                wait_for_proxy(process, proxy_port)
                with ThreadPoolExecutor(max_workers=1) as executor:
                    for name, listener, context, expected in (
                        ("https", https, tls, (0, 200, True, 200)),
                        ("tls_stall", stall, None, (28, 200, False, 0)),
                    ):
                        probe_finished = Event()
                        upstream = executor.submit(serve, listener, context, probe_finished)
                        target = listener.getsockname()[1]
                        try:
                            client_port, stages = probe(proxy_port, target, certificate)
                        finally:
                            probe_finished.set()
                        evidence = log_evidence(directory, client_port, target, upstream.result(timeout=6))
                        print(json.dumps({"case": name, "curl_exit": stages[0], "connect": stages[1],
                                          "tls": stages[2], "http": stages[3], **evidence}))
                        if stages != expected or not all(evidence.values()):
                            raise RuntimeError(f"Xray route control failed for {name}")
            finally:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


if __name__ == "__main__":
    build = Path(__file__).resolve().parents[1] / "build"
    build.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="xray-control-", dir=build) as temporary:
        run_control(Path(temporary))
