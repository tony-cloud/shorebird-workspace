#!/usr/bin/env python3
"""Exercise the bundled installer on a disposable Linux Docker host, using loopback only."""

from __future__ import annotations

from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import secrets
import signal
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

HOST = "updates.example.test"
LOOPBACK = "127.0.0.1"
ROOT_CA = "caddy-data/caddy/pki/authorities/local/root.crt"
PAYLOAD = b"Disposable test release artifact"


class Failure(Exception):
    """Only messages safe to print to a public CI log."""


def require(condition, message):
    if not condition:
        raise Failure(message)


def run(label, *args, timeout=30):
    # Subprocess output may contain bootstrap credentials or environment variables.
    env = None
    if args[0] == "docker":
        args = ("docker", "--host", "unix:///var/run/docker.sock", *args[1:])
        env = {k: v for k, v in os.environ.items() if not k.startswith(("COMPOSE_", "DOCKER_", "BUILDX_"))}
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          start_new_session=True, env=env) as process:
        try:
            output, _ = process.communicate(timeout=timeout)
        except BaseException:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
            raise
        if process.returncode:
            for stage in (b"Checking local Docker", b"Validating Caddy", b"Building Shorebird server",
                          b"Starting services"):
                if stage in output:
                    label = stage.decode()
            raise Failure(f"{label} failed (exit {process.returncode})")
        return output.decode().strip()


@dataclass
class Endpoint:
    address: str
    port: int
    ca: Path | None = None

    def request(self, method, path, body=None, *, expected=200, token=None, content_type=None):
        headers = {}
        if token:
            headers["Authorization"] = "Bearer " + token
        if isinstance(body, dict):
            body = json.dumps(body).encode()
            content_type = "application/json"
        if content_type:
            headers["Content-Type"] = content_type
        connection = http.client.HTTPConnection(self.address, self.port, timeout=5)
        try:
            if self.ca:
                # Connect to a numeric address but check SNI, certificate and Host as in production.
                context = ssl.create_default_context(cafile=self.ca)
                connection.connect()
                connection.sock = context.wrap_socket(connection.sock, server_hostname=HOST)
                headers["Host"] = HOST
            connection.request(method, path, body, headers)
            response = connection.getresponse()
            # Keep query strings, response bodies and headers out of failure messages.
            require(response.status == expected,
                    f"{method} {path.split('?')[0]} expected HTTP {expected}, got {response.status}")
            return response.read()
        finally:
            connection.close()

    def json(self, *args, **kwargs):
        return json.loads(self.request(*args, **kwargs))


ADMIN = Endpoint(LOOPBACK, 18080)


def ready(endpoint):
    deadline = time.monotonic() + 60
    while True:
        try:
            health = endpoint.json("GET", "/health")
            require(health["status"] == "ok" and health["backend"] == {
                "storage": "Local filesystem", "database": "sqlite",
            }, "Unexpected health status or backend")
            return
        except (OSError, http.client.HTTPException, Failure):
            if time.monotonic() >= deadline:
                raise
            time.sleep(1)


def compose(state, *args):
    project = json.loads((state / "deployment.json").read_bytes())["project"]
    return run("Compose " + args[0], "docker", "compose", "--env-file", "/dev/null", "--project-name", project,
               "--file", state / "compose.json", *args, timeout=60)


@contextmanager
def haproxy(state):
    fixture = state.parent / "frontend"
    fixture.mkdir(mode=0o700)
    cert = fixture / "frontend.crt"
    key = fixture / "frontend.key"
    run("Create test certificate", "openssl", "req", "-x509", "-newkey", "rsa:2048",
        "-nodes", "-keyout", key, "-out", cert, "-days", "1", "-subj", f"/CN={HOST}",
        "-addext", f"subjectAltName=DNS:{HOST}")
    (fixture / "frontend.pem").write_bytes(cert.read_bytes() + key.read_bytes())
    (fixture / "haproxy.cfg").write_text("""defaults
    mode http
    timeout connect 5s
    timeout client 10s
    timeout server 10s
frontend smoke
    bind 127.0.0.1:18443 ssl crt /fixture/frontend.pem
""" + (state / "haproxy.cfg").read_text())
    # Share the Linux runner's loopback so the generated 127.0.0.1 backend is used verbatim.
    options = ["--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
               "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{fixture}:/fixture:ro",
               "haproxy:3.2-alpine", "haproxy", "-f", "/fixture/haproxy.cfg"]
    run("Validate HAProxy configuration", "docker", "run", "--rm", "--network=none",
        *options, "-c", timeout=120)
    container = run("Create HAProxy", "docker", "create", "--network=host", *options, "-db")
    try:
        run("Start HAProxy", "docker", "start", container)
        yield cert
    finally:
        run("Remove HAProxy", "docker", "rm", "--force", container)


def check_upstream_headers(container):
    # The Go API returns its configured base URL even if a proxy sends the wrong Host.
    config = run("Adapt mounted Caddy configuration", "docker", "exec", container, "caddy",
                 "adapt", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile")

    def proxies(node):
        if isinstance(node, dict):
            if node.get("handler") == "reverse_proxy":
                yield node
            for value in node.values():
                yield from proxies(value)
        elif isinstance(node, list):
            for value in node:
                yield from proxies(value)

    handlers = list(proxies(json.loads(config)))
    require(handlers, "No Caddy upstream handlers found")
    for handler in handlers:
        tls = handler["transport"]["tls"]
        require(handler["headers"]["request"]["set"]["Host"] == [HOST]
                and tls["server_name"] == HOST and not tls.get("insecure_skip_verify"),
                "Caddy must preserve the public Host and verify the upstream certificate")


def check_services(state, mode):
    for service in ("server", "caddy"):
        container = compose(state, "ps", "--quiet", service)
        require(len(container.splitlines()) == 1, f"Expected one running {service}")
        processes = run("Inspect process UIDs", "docker", "top", container, "-eo", "pid,uid")
        users = {int(row.split()[-1]) for row in processes.splitlines()[1:]}
        require(users == {os.getuid()},
                f"{service} must run as the unprivileged installer user")
        network = json.loads(run("Inspect container network", "docker", "inspect",
                                 "--format", "{{json .NetworkSettings}}", container))
        bindings = [(entry["HostIp"], entry["HostPort"]) for items in (network["Ports"] or {}).values()
                    for entry in items or []]
        backend = "18081" if mode == "haproxy" else "18443"
        expected = [(LOOPBACK, "18080"), (LOOPBACK, backend)] if service == "caddy" else []
        require(sorted(bindings) == expected, f"Unexpected published ports for {service}")
        if service == "server":
            bridge, = network["Networks"].values()
            address = ipaddress.IPv4Address(bridge["IPAddress"])
            require(address.is_private, "Expected a private Docker bridge address")
            ready(Endpoint(str(address), 8443, state / "tls/ca.crt"))
        else:
            check_upstream_headers(container)


def login(credentials, *, bootstrap=False):
    result = ADMIN.json("POST", "/auth/token", credentials)
    require(result.get("must_change_password", False) is bootstrap, "Unexpected password policy")
    return result["token"]


def grant(url, operation):
    parsed = urlsplit(url)
    require(parsed.scheme == "https" and parsed.netloc == HOST and not parsed.fragment
            and parsed.path.startswith(f"/storage/{operation}/releases/") and parsed.query,
            "Unexpected storage grant origin or scope")
    return parsed.path + "?" + parsed.query


def upload_release(public, token):
    app = ADMIN.json("POST", "/api/v1/apps", {"display_name": "Smoke"}, token=token, expected=201)
    check = public.json("POST", "/api/v1/patches/check", {
        "app_id": app["id"], "release_version": "1.0.0+1", "platform": "ios",
        "arch": "aarch64", "channel": "stable",
    })
    require(check["patch_available"] is False, "Unexpected device check result for empty app")
    releases = f"/api/v1/apps/{app['id']}/releases"
    release = ADMIN.json("POST", releases, {"version": "1.0.0+1", "flutter_revision": "a" * 40},
                         token=token, expected=201)["release"]
    path = f"{releases}/{release['id']}/artifacts"
    fields = {"arch": "xcarchive", "platform": "ios", "filename": "baseline.zip",
              "hash": hashlib.sha256(PAYLOAD).hexdigest(), "size": len(PAYLOAD)}
    body = "".join(f'--smoke\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'
                   for k, v in fields.items()) + "--smoke--\r\n"
    artifact = ADMIN.json("POST", path, body.encode(), token=token, expected=201,
                          content_type="multipart/form-data; boundary=smoke")
    public.request("PUT", grant(artifact["url"], "upload"), PAYLOAD,
                   content_type="application/octet-stream")
    stored, = ADMIN.json("GET", path, token=token)["artifacts"]
    download = grant(stored["url"], "dl")
    public.request("GET", download.split("?")[0], expected=403)
    require(public.request("GET", download) == PAYLOAD, "Signed download differed from upload")
    return download


def exercise(installer, state, mode):
    # Leave the default mode implicit to catch accidental changes to port ownership.
    options = [] if mode == "haproxy" else ["--mode", "standalone"]

    def deploy(action):
        print(f"{mode} installer {action}", flush=True)
        run(action, sys.executable, installer, "--state-dir", state, "--local-test", *options, HOST, action,
            timeout=600 if action == "deploy" else 60)

    deploy("deploy")
    deploy("status")
    check_services(state, mode)
    if mode == "haproxy":
        # The bare loopback Host must not match the backend's public hostname.
        Endpoint(LOOPBACK, 18081).request("GET", "/health", expected=404)
    with (haproxy(state) if mode == "haproxy" else nullcontext(state / ROOT_CA)) as ca:
        check_routes(Endpoint(LOOPBACK, 18443, ca), state, mode, deploy)


def check_routes(public, state, mode, deploy):
    ready(public)
    for path in ("/", "/dashboard", "/auth/login", "/api/v1/users/me"):
        public.request("GET", path, expected=404)
    for path in ("/auth/register", "/auth/token"):
        public.request("POST", path, {}, expected=404)
    ADMIN.request("GET", "/dashboard")
    ADMIN.request("POST", "/auth/register", {}, expected=404)
    print("Verified both TLS endpoints, process UIDs, loopback bindings and public denials", flush=True)

    credentials = json.loads((state / "bootstrap.json").read_bytes())
    token = login(credentials, bootstrap=True)
    password = "Aa1!" + secrets.token_urlsafe(24)
    ADMIN.request("PATCH", "/api/v1/users/me/password",
                  {"current_password": credentials["password"], "new_password": password},
                  token=token, expected=204)
    credentials["password"] = password
    token = login(credentials)
    user = ADMIN.json("GET", "/api/v1/users/me", token=token)
    require(user["is_admin"] and user["email"] == credentials["email"]
            and user["jwt_issuer"] == f"https://{HOST}/auth", "Unexpected private admin identity")
    download = upload_release(public, token)
    print("Verified private login, device check and signed release upload/download", flush=True)

    files = ("bootstrap.json", "server.env", "selection-v3.json", "tls/ca.crt", "tls/server.key",
             "haproxy.cfg" if mode == "haproxy" else ROOT_CA)
    persisted = {name: (state / name).read_bytes() for name in files}
    for restart in (False, True):
        if restart:
            deploy("stop")
            require(not compose(state, "ps", "--quiet", "--status", "running"),
                    "Services still running after stop")
        deploy("deploy")
        ready(public)
        require(all((state / name).read_bytes() == content for name, content in persisted.items()),
                "Deployment replaced bootstrap, selection or TLS state")
        require(ADMIN.json("GET", "/api/v1/users/me", token=token)["id"] == user["id"],
                "Original admin session did not survive redeployment")
        require(public.request("GET", download) == PAYLOAD, "Stored artifact or signed grant was lost")
    login(credentials)
    print("Verified repeat deployment and stop/restart with persisted credentials and data", flush=True)


def main():
    require(sys.platform == "linux" and os.geteuid() != 0, "Use an unprivileged Linux runner")
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    with tempfile.TemporaryDirectory(prefix="shorebird-smoke-") as directory:
        installer = Path(directory) / "deploy-shorebird-test.py"
        run("Bundle installer", sys.executable, Path(__file__).with_name("build_public_test_server.py"),
            "--output", installer)
        for mode in ("haproxy", "standalone"):
            state = Path(directory) / mode
            try:
                exercise(installer, state, mode)
            finally:
                if (state / "deployment.json").is_file() and (state / "compose.json").is_file():
                    compose(state, "down", "--volumes", "--rmi", "local", "--timeout", "10")


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        sys.exit(str(error))
    except Exception as error:
        # HTTP and subprocess exceptions can include sensitive URLs and arguments.
        sys.exit(f"Smoke test failed ({type(error).__name__})")
