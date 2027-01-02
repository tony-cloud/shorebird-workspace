#!/usr/bin/env python3
"""Run the Bash installer and its production updater on a disposable Linux runner."""

from __future__ import annotations

import base64
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import http.client
import json
import os
from pathlib import Path
import pwd
import secrets
import shlex
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
import zipfile

ROOT = Path(__file__).resolve().parents[1]
HOST = "updates.example.test"
LOOPBACK = "127.0.0.1"
ORIGIN = f"https://{HOST}"
PAYLOAD = b"Disposable test release artifact"
UPDATER = "/api/v1/admin/server/update"
PINS = "signing/server-update.trusted-keys"


class Failure(Exception):
    """Only messages safe to print to a public CI log."""


def require(condition, message):
    if not condition:
        raise Failure(message)


def run(label, *args, timeout=30, answers=None, reject=False, cwd=None, env=None):
    # A terminal transcript can contain bootstrap credentials, DSNs and local tokens.
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, start_new_session=True, cwd=cwd, env=env) as process:
        try:
            output, _ = process.communicate(answers, timeout=timeout)
        except BaseException as error:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
            if isinstance(error, subprocess.TimeoutExpired):
                raise Failure(f"{label} timed out after {timeout} seconds") from None
            raise
        if answers is not None and process.returncode and not reject:
            for hint in ("Backend or updater readiness failed", "Update rejected", "Upload interrupted",
                         "Update failed or was rolled back", "Update did not reach healthy status",
                         "Docker Engine 28 or newer is required", "Another wizard is managing this installation",
                         "No systemd user manager", "Input ended before the wizard finished"):
                if hint.encode() in output:
                    raise Failure(f"{label} failed. {hint}")
        require(process.returncode == (1 if reject else 0),
                f"{label} returned unexpected exit {process.returncode}")
        return output.decode(errors="replace").strip()


def bundle(checkout, installer):
    run("Bundle Bash installer", "bash", "scripts/build_public_test_server.sh", "--output",
        installer, cwd=checkout, timeout=900)
    run("Verify installer checksum", "sha256sum", "-c", installer.name + ".sha256", cwd=installer.parent)


def fixture(work):
    print("Building a disposable installer and signed update", flush=True)
    checkout = work / "workspace"
    server = checkout / "shorebird-server"
    for source, target in ((ROOT, checkout), (ROOT / "shorebird-server", server)):
        run("Clone fixture", "git", "clone", "--shared", "--no-recurse-submodules", source, target,
            timeout=120)
    require(run("Read server revision", "git", "rev-parse", "HEAD", cwd=server) ==
            run("Read workspace gitlink", "git", "rev-parse", "HEAD:shorebird-server", cwd=checkout),
            "The fixture must start from the workspace server gitlink")

    # Both release paths use their normal committed-input checks. The private
    # key stays outside either checkout and is discarded before installation.
    key = work / "update.pem"
    public = work / "public.der"
    run("Generate disposable signer", "openssl", "genpkey", "-algorithm", "ED25519", "-out", key)
    run("Export public key", "openssl", "pkey", "-in", key, "-pubout", "-outform", "DER", "-out", public)
    raw = public.read_bytes()[-32:]
    pin = base64.b64encode(raw).decode()
    (server / PINS).write_text(pin + "\n")
    for repo, path in ((server, PINS), (checkout, "shorebird-server")):
        run("Stage disposable pin", "git", "add", "--", path, cwd=repo)
        run("Record disposable pin", "git", "-c", "user.name=Smoke",
            "-c", "user.email=smoke@example.test", "commit", "-m", "Pin disposable signer", cwd=repo)

    installer = work / "install.sh"
    bundle(checkout, installer)
    builder = server / "scripts/build_update_zip.py"
    initial = run("Read initial version", sys.executable, builder, "--print-version")
    updated = initial.split("-", 1)[0]  # Stable successor to the bundled prerelease.
    run("Sign new version", sys.executable, builder, "--production", "--key", key,
        "--trusted-keys", pin, "--target", "linux-amd64", "--version", updated,
        "--out", work / "updates", timeout=300)
    key.unlink()
    archive, = (work / "updates" / updated).glob("*.zip")
    tampered = work / "tampered.zip"
    with zipfile.ZipFile(archive) as src, zipfile.ZipFile(tampered, "w") as dst:
        for entry in src.infolist():
            data = src.read(entry)
            if entry.filename.endswith(".manifest.json"):
                data += b" "
            dst.writestr(entry, data)
    return installer, initial, updated, "sha256:" + hashlib.sha256(raw).hexdigest(), archive, tampered


@dataclass
class Endpoint:
    port: int
    ca: Path | None = None
    source_ip: str | None = None

    def request(self, method, path, body=None, *, expected=200, token=None, content_type=None, host=HOST):
        headers = {}
        if token:
            headers["Authorization"] = "Bearer " + token
        if isinstance(body, dict):
            body = json.dumps(body).encode()
            content_type = "application/json"
        if content_type:
            headers["Content-Type"] = content_type
        source = (self.source_ip, 0) if self.source_ip else None
        connection = http.client.HTTPConnection(LOOPBACK, self.port, timeout=5, source_address=source)
        try:
            if self.ca:
                # Never resolve the public name. Still verify SNI, certificate and Host.
                context = ssl.create_default_context(cafile=self.ca)
                connection.connect()
                connection.sock = context.wrap_socket(connection.sock, server_hostname=HOST)
                headers["Host"] = host
            connection.request(method, path, body, headers)
            response = connection.getresponse()
            require(response.status == expected,
                    f"{method} {path.split('?')[0]} expected HTTP {expected}, got {response.status}")
            return response.read()
        finally:
            connection.close()

    def json(self, *args, **kwargs):
        return json.loads(self.request(*args, **kwargs))

    def ready(self, database="sqlite"):
        deadline = time.monotonic() + 60
        while True:
            try:
                health = self.json("GET", "/health")
                require(health["status"] == "ok" and health["backend"] == {
                    "storage": "Local filesystem", "database": database,
                }, "Unexpected health status or backend")
                return
            except (OSError, http.client.HTTPException, Failure):
                if time.monotonic() >= deadline:
                    raise
                time.sleep(1)


def wizard(installer, state, *answers, reject=False, timeout=90):
    # util-linux script provides /dev/tty, including for the hidden database URL.
    command = shlex.join(["bash", str(installer), "--state-dir", str(state)])
    return run(f"{state.name} wizard {answers[0] or 'default'}", "script", "--echo=never", "-qec",
               command, "/dev/null", answers=("\n".join(map(str, answers)) + "\n").encode(),
               reject=reject, timeout=timeout)


def cleanup(installer, state, runtime):
    project = json.loads((state / "deployment.json").read_bytes())["project"]
    try:
        wizard(installer, state, "stop")
    finally:
        if runtime == "docker":
            label = f"label=io.shorebird.test.state={state}"
            if run("Find smoke container", "docker", "ps", "-aq", "--filter", label):
                run("Remove smoke container", "docker", "rm", "-f", project)
            if run("Find smoke image", "docker", "image", "ls", "-q", "--filter", label, project + ":local"):
                run("Remove smoke image", "docker", "image", "rm", project + ":local")
        elif runtime == "systemd":
            unit = project + ".service"
            config_dir = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
            unit_path = config_dir / "systemd/user" / unit
            if unit_path.is_file():
                run("Disable user service", "systemctl", "--user", "disable", "--now", unit)
                unit_path.unlink()
                run("Reload user services", "systemctl", "--user", "daemon-reload")


@contextmanager
def deployment(installer, state, runtime="manual", ingress="haproxy", db_url=None, *, db_socket=None,
               admin_email=""):
    database = "postgres" if db_url or db_socket else "sqlite"
    print(f"Installing {runtime}, {database}, {ingress}", flush=True)
    answers = ["" if runtime == "systemd" else runtime, "" if ingress == "haproxy" else ingress, ""]
    if runtime == "docker":
        answers.insert(2, "0")  # The terminal must prompt again before accepting the default port.
    if ingress != "http":
        answers += [ORIGIN]
    if db_socket:
        answers += ["3", *db_socket]
    else:
        answers += ["postgres", db_url] if db_url else [""]
    answers += ["", admin_email]
    if runtime != "docker":
        answers += [""]  # No automatic update checks.
    answers += ["y"]
    meta = state / "deployment.json"
    try:
        transcript = wizard(installer, state, *answers, timeout=240)
        if runtime == "docker":
            require(transcript.count("Backend port on 127.0.0.1") == 2, "Expected one backend port retry")
        config = json.loads(meta.read_bytes())
        require(config["runtime"] == runtime and config["ingress"] == ingress and
                config["database"] == database and int(config["port"]) == 18081,
                "Installer did not preserve the selected runtime, ingress or database")
        setting = "SHOREBIRD_SELECTION_V3_CONFIG="
        settings = (state / "server.env").read_text().splitlines()
        selection = [line for line in settings if line.startswith(setting)]
        env = dict(line.split("=", 1) for line in settings)
        if admin_email:
            require(config["email"] == env["DEFAULT_ADMIN_EMAIL"] == admin_email,
                    "Installer ignored the custom administrator email")
        smtp = env["SMTP_MASTER_KEY"]
        raw = base64.b64decode(smtp, validate=True)
        require(len(raw) == 32 and raw != base64.b64decode(env["PATCH_SIGNING_MASTER_KEY"], validate=True)
                and raw != bytes.fromhex(env["JWT_SECRET"])[:32], "Expected an independent SMTP master key")
        require(smtp not in transcript, "Installer exposed SMTP master key")
        home = Path("/app") if runtime == "docker" else state
        expected = [] if ingress == "http" else [f"{setting}{home}/selection-v3.json"]
        require(selection == expected, "Unexpected Protocol 3 config path in server.env")
        endpoint = Endpoint(18081, None if ingress == "http" else state / "tls/ca.crt")
        endpoint.ready(database)
        if runtime != "docker":
            listeners = set()
            for table in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")):
                if table.exists():
                    for row in table.read_text().splitlines()[1:]:
                        fields = row.split()
                        address, port = fields[1].split(":")
                        if fields[3] == "0A" and int(port, 16) == endpoint.port:
                            listeners.add(address)
            require(listeners == {"0100007F"}, "Native server must listen only on IPv4 loopback")
        status = wizard(installer, state, "status")
        require(smtp not in status and (state / "server.env").read_text().splitlines() == settings,
                "Status exposed or replaced deployment credentials")
        yield endpoint
    finally:
        if meta.is_file():
            failed = sys.exc_info()[0] is not None
            try:
                cleanup(installer, state, runtime)
            except Exception:
                if not failed:
                    raise
                print(f"Cleanup also failed for {state.name}", file=sys.stderr)


@contextmanager
def postgres(work):
    bindir = Path(run("Locate PostgreSQL", "pg_config", "--bindir"))
    role = pwd.getpwuid(os.getuid()).pw_name
    bootstrap = "smoke_admin" if role == "smoke" else "smoke"
    password = secrets.token_hex(24)
    pwfile = work / "pg-password"
    pwfile.write_text(password + "\n")
    data = work / "db"
    run("Initialize PostgreSQL", bindir / "initdb", "-D", data, "-U", bootstrap,
        "--auth-host=scram-sha-256", "--auth-local=peer", "--pwfile", pwfile)
    ctl = (bindir / "pg_ctl", "-D", data, "-w")
    run("Start PostgreSQL", *ctl, "-l", work / "postgres.log", "-o",
        f"-h {LOOPBACK} -p 15432 -k {shlex.quote(str(work))}", "start", timeout=65)
    try:
        # Keep the bootstrap password out of psql's arguments and the wizard environment.
        pwfile.write_text(f"{LOOPBACK}:15432:postgres:{bootstrap}:{password}\n")

        def admin(sql):
            return run("Prepare or inspect socket database", bindir / "psql", "-X", "-w", "-Atq",
                       "-h", LOOPBACK, "-p", "15432", "-U", bootstrap, "-d", "postgres",
                       "-v", "ON_ERROR_STOP=1", "-v", f"owner={role}", answers=sql.encode(),
                       env=dict(os.environ, PGPASSFILE=str(pwfile)))

        admin('CREATE ROLE :"owner" LOGIN CREATEDB;\nCREATE DATABASE socket_test OWNER :"owner";\n')
        yield (f"postgres://{bootstrap}:{password}@{LOOPBACK}:15432/postgres?sslmode=disable",
               (work, "15432", role, "socket_test"), admin)
    finally:
        run("Stop PostgreSQL", *ctl, "-m", "fast", "stop", timeout=65)


def proxy_options(state, service):
    return ["--cap-drop=ALL", "--security-opt=no-new-privileges", "--user", f"{os.getuid()}:{os.getgid()}",
            "-v", f"{state}/tls/ca.crt:/etc/{service}/shorebird-test-ca.crt:ro"]


@contextmanager
def haproxy(state):
    frontend = state.parent / "frontend"
    frontend.mkdir()
    cert = frontend / "frontend.crt"
    key = frontend / "frontend.key"
    run("Create test certificate", "openssl", "req", "-x509", "-newkey", "rsa:2048",
        "-nodes", "-keyout", key, "-out", cert, "-days", "1", "-subj", f"/CN={HOST}",
        "-addext", f"subjectAltName=DNS:{HOST}")
    (frontend / "frontend.pem").write_bytes(cert.read_bytes() + key.read_bytes())
    snippet = (state / "haproxy.cfg").read_text()
    require(f"http-request set-header Host {HOST}" in snippet and "verify required" in snippet
            and f"verifyhost {HOST}" in snippet, "HAProxy must preserve Host and verify backend TLS")
    (frontend / "haproxy.cfg").write_text("""defaults
    mode http
    timeout connect 5s
    timeout client 10s
    timeout server 10s
frontend smoke
    bind 127.0.0.1:18443 ssl crt /fixture/frontend.pem
""" + snippet)
    # Use the generated loopback backend verbatim, without a public listener.
    options = [*proxy_options(state, "haproxy"), "--read-only", "-v", f"{frontend}:/fixture:ro",
               "haproxy:3.2-alpine", "haproxy", "-f", "/fixture/haproxy.cfg"]
    run("Validate HAProxy configuration", "docker", "run", "--rm", "--network=none",
        *options, "-c", timeout=120)
    container = run("Create HAProxy", "docker", "create", "--network=host", *options, "-db")
    try:
        run("Start HAProxy", "docker", "start", container)
        # Linux routes 127/8 locally. Distinguish the client from the proxy's backend connection.
        yield Endpoint(18443, cert, source_ip="127.0.0.2")
    finally:
        run("Remove HAProxy", "docker", "rm", "--force", container)


def validate_caddy(state):
    run("Validate isolated Caddy configuration", "docker", "run", "--rm", "--network=none",
        *proxy_options(state, "caddy"), "-v", f"{state}/Caddyfile:/etc/caddy/Caddyfile:ro",
        "-e", "XDG_DATA_HOME=/tmp/data", "-e", "XDG_CONFIG_HOME=/tmp/config", "caddy:2-alpine",
        "caddy", "validate", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile", timeout=120)


def login(endpoint, credentials, *, bootstrap=False):
    result = endpoint.json("POST", "/auth/token", credentials)
    require(result.get("must_change_password", False) is bootstrap, "Unexpected password policy")
    return result["token"]


def change_password(endpoint, state):
    credentials = json.loads((state / "bootstrap.json").read_bytes())
    token = login(endpoint, credentials, bootstrap=True)
    password = "Aa1!" + secrets.token_urlsafe(24)
    endpoint.request("PATCH", "/api/v1/users/me/password",
                     {"current_password": credentials["password"], "new_password": password},
                     token=token, expected=204)
    credentials["password"] = password
    token = login(endpoint, credentials)
    user = endpoint.json("GET", "/api/v1/users/me", token=token)
    require(user["is_admin"] and user["email"] == credentials["email"], "Unexpected admin identity")
    settings = endpoint.json("GET", "/auth/public-settings")
    require(settings["registration_enabled"] is False and settings["sso_registration_enabled"] is False,
            "Registration must be disabled on a fresh installation")
    smtp = endpoint.json("GET", "/api/v1/admin/smtp", token=token)
    require(smtp["editable"] is True and smtp["configured"] is False,
            "Expected editable, unconfigured SMTP settings")
    return credentials, token, user


def change_default_email(installer, state):
    names = ("bootstrap.json", "server.env", "deployment.json", "identities.sha256")
    before = {name: (state / name).read_bytes() for name in names}
    old = json.loads(before["deployment.json"])["email"]
    new = "future-admin@example.test"
    wizard(installer, state, "5", new, "n")
    require(all((state / name).read_bytes() == before[name] for name in names),
            "Cancelling a default email change modified deployment state")
    output = wizard(installer, state, "5", "invalid", new, "y")
    require("Enter a valid administrator email" in output and "/account" in output and
            json.loads(before["bootstrap.json"])["password"] not in output,
            "Unexpected default email validation, guidance or credential exposure")
    expected = before.copy()
    for name in ("server.env", "deployment.json"):
        expected[name] = before[name].replace(old.encode(), new.encode())
    digest = hashlib.sha256(expected["server.env"]).hexdigest().encode()
    expected["identities.sha256"] = digest + before["identities.sha256"][64:]
    require(all((state / name).read_bytes() == expected[name] and
                (state / name).stat().st_mode & 0o777 == 0o600 for name in names),
            "Default email change did not preserve credentials, checksums or permissions")


def grant(url, operation):
    parsed = urlsplit(url)
    require(parsed.scheme == "https" and parsed.netloc == HOST and not parsed.fragment
            and parsed.path.startswith(f"/storage/{operation}/releases/") and parsed.query,
            "Unexpected storage grant origin or scope")
    return parsed.path + "?" + parsed.query


def upload_release(public, token):
    app = public.json("POST", "/api/v1/apps", {"display_name": "Smoke"}, token=token, expected=201)
    check = public.json("POST", "/api/v1/patches/check", {
        "app_id": app["id"], "release_version": "1.0.0+1", "platform": "ios",
        "arch": "aarch64", "channel": "stable",
    })
    require(check["patch_available"] is False, "Unexpected device check result for empty app")
    releases = f"/api/v1/apps/{app['id']}/releases"
    release = public.json("POST", releases, {"version": "1.0.0+1", "flutter_revision": "a" * 40},
                          token=token, expected=201)["release"]
    probe = json.loads((ROOT / "shorebird-server/testdata/selection-v3/requests/signed-free-base.json").read_bytes())
    probe["request"].update(app_id=app["id"], release_version="1.0.0+1")
    result = public.json("POST", "/api/v1/patches/check", probe, expected=409)
    require(result["code"] == "trust_unverified", "Unprovisioned Protocol 3 request did not fail closed")
    path = f"{releases}/{release['id']}/artifacts"
    fields = {"arch": "xcarchive", "platform": "ios", "filename": "baseline.zip",
              "hash": hashlib.sha256(PAYLOAD).hexdigest(), "size": len(PAYLOAD)}
    body = "".join(f'--smoke\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'
                   for k, v in fields.items()) + "--smoke--\r\n"
    artifact = public.json("POST", path, body.encode(), token=token, expected=201,
                           content_type="multipart/form-data; boundary=smoke")
    public.request("PUT", grant(artifact["url"], "upload"), PAYLOAD, content_type="application/octet-stream")
    stored, = public.json("GET", path, token=token)["artifacts"]
    download = grant(stored["url"], "dl")
    public.request("GET", download.split("?")[0], expected=403)
    require(public.request("GET", download) == PAYLOAD, "Signed download differed from upload")
    return download


def correct_user_email(installer, state, public, admin_token, admin_password, admin_id):
    old = "invited@example.test"
    new = "corrected@example.test"
    password = "Aa1!" + secrets.token_urlsafe(24)
    invitation = public.json("POST", "/api/v1/admin/invitations", {
        "email": old, "delivery": "manual", "confirm_verified": True,
    }, token=admin_token, expected=201)
    link = urlsplit(invitation["invite_url"])
    require(link.scheme == "https" and link.netloc == HOST and link.path == "/dashboard"
            and not link.query and link.fragment.startswith("invite="), "Unexpected private invitation link")
    public.request("POST", "/auth/invitations/accept", {
        "token": link.fragment.removeprefix("invite="), "name": "Invited user", "password": password,
    }, expected=201)
    credentials = {"email": old, "password": password}
    session = login(public, credentials)
    me = "/api/v1/users/me"
    user = public.json("GET", me, token=session)
    require(user["email"] == old and not user["is_admin"], "Expected an ordinary invited user")
    public.request("POST", me + "/email/begin", {"email": new, "current_password": password},
                   token=session, expected=503)
    path = f"/api/v1/admin/users/{user['id']}/email"
    change = {"email": old, "new_email": new.upper(), "confirm_verified": True}
    public.request("POST", path, dict(change, current_password=password), token=session, expected=403)
    result = public.json("POST", path, dict(change, current_password=admin_password), token=admin_token)
    require(result["email"] == new and result["email_verified"] is True,
            "Administrator did not verify the corrected address")
    public.request("GET", me, token=session, expected=401)
    public.request("POST", "/auth/token", credentials, expected=401)

    def verify_identity():
        token = login(public, {"email": new, "password": password})
        current = public.json("GET", me, token=token)
        require(current["id"] == user["id"] and current["email"] == new
                and current["email_verified"] is True and not current["is_admin"],
                "Corrected login did not preserve the verified user identity")
        users = public.json("GET", "/api/v1/admin/users", token=admin_token)["users"]
        require(len(users) == 2 and {u["id"] for u in users} == {admin_id, user["id"]},
                "Correcting the address changed the set of users")

    verify_identity()
    wizard(installer, state, "stop")
    wizard(installer, state, "start")
    public.ready()
    verify_identity()
    print("Verified administrator email correction without SMTP and login after restart", flush=True)


def exercise(installer, initial, updated, key_id, archive, tampered):
    state = installer.parent / "native"
    with deployment(installer, state, admin_email="first-admin@example.test"), haproxy(state) as public:
        public.ready()
        public.request("GET", "/health", host="wrong.example.test", expected=503)
        html = public.request("GET", "/dashboard")
        for asset in ("/web/css/style.css", "/web/js/app.js", "/web/js/account.js", "/web/js/security.js"):
            require(asset.encode() in html and public.request("GET", asset) == (state / asset[1:]).read_bytes(),
                    "Dashboard asset missing or incorrect")
        public.request("GET", "/auth/login?continue=http%3A%2F%2Flocalhost%3A51111%2Fcallback")
        public.request("POST", "/auth/register", {}, expected=403)
        for method in ("GET", "POST"):
            public.request(method, "/api/v1/server/update/local", expected=403)
        require(json.loads((state / "selection-v3.json").read_bytes()) == {"audience": ORIGIN, "apps": {}},
                "Unexpected Protocol 3 audience or trust")
        credentials, token, user = change_password(public, state)
        sessions = public.json("GET", "/auth/api/sessions", token=token)["sessions"]
        require([s.get("ip_address") for s in sessions if s["is_current"]] == [public.source_ip],
                "Expected the public login session to record the HAProxy client's source address")
        print("Verified HAProxy client address on the current session and local updater denial", flush=True)
        require(user["jwt_issuer"] == ORIGIN + "/auth", "Unexpected issuer")
        require(public.request("GET", "/account") == html, "Account page is unavailable")
        change_default_email(installer, state)
        download = upload_release(public, token)
        print("Verified TLS, dashboard, API, public denials, Protocol 3 refusal and storage grants", flush=True)
        files = ("bootstrap.json", "server.env", "selection-v3.json", "tls/ca.crt", "tls/server.key")
        persisted = {name: (state / name).read_bytes() for name in files}

        def verify(version):
            public.ready()
            status = public.json("GET", UPDATER, token=token)
            require(status["mode"] == "active" and status["current_version"] == version
                    and status["trusted_key_ids"] == [key_id] and not status.get("development_trust")
                    and not status["auto_update"], "Expected the active production updater with the fixture pin")
            require(all((state / name).read_bytes() == value for name, value in persisted.items()),
                    "Installation replaced credentials, selection or TLS state")
            require(public.json("GET", "/api/v1/users/me", token=token)["id"] == user["id"],
                    "Admin session was lost")
            users = public.json("GET", "/api/v1/admin/users", token=token)["users"]
            require(len(users) == 1 and users[0]["id"] == user["id"] and users[0]["is_admin"]
                    and users[0]["email"] == credentials["email"],
                    "Default email change created or renamed an administrator")
            require(public.request("GET", download) == PAYLOAD, "Stored artifact or signed grant was lost")
            return status

        verify(initial)
        wizard(installer, state, "update", tampered, "y", reject=True)
        require(not verify(initial).get("journal_state"), "Invalid update created a journal")
        events = public.json("GET", UPDATER + "/audit", token=token)["events"]
        require(any(e["action"] == "server.update.local_upload" and e["result"] == "signature_invalid"
                    for e in events), "No updater audit evidence for invalid ZIP rejection")
        print("Rejected an altered signature. Installing the signed ZIP and waiting for its trial", flush=True)
        wizard(installer, state, "update", archive, "y", timeout=600)
        status = verify(updated)
        require(status["journal_state"] == "healthy" and status["rollback_version"] == initial,
                "Update did not finish its trial with rollback available")
        wizard(installer, state, "stop")
        with socket.socket() as sock:
            require(sock.connect_ex((LOOPBACK, 18081)) != 0, "Server still listening after stop")
        # Remove only the last setting, keeping the loopback binding intact even
        # if the installer were to start a server with this incomplete file.
        env = state / "server.env"
        truncated = b"".join(persisted["server.env"].splitlines(keepends=True)[:-1])
        try:
            env.write_bytes(truncated)
            refusal = wizard(installer, state, "start", reject=True)
            require("identity checksum" in refusal and env.read_bytes() == truncated
                    and not (state / "server.pid").exists(),
                    "Startup did not preserve and reject the truncated server.env")
            with socket.socket() as sock:
                require(sock.connect_ex((LOOPBACK, 18081)) != 0, "Server started with truncated server.env")
        finally:
            env.write_bytes(persisted["server.env"])
        wizard(installer, state, "start")
        verify(updated)
        login(public, credentials)
        print("Verified signed update, truncated configuration refusal and one unchanged admin after restart",
              flush=True)
        correct_user_email(installer, state, public, token, credentials["password"], user["id"])


def main():
    require(sys.platform == "linux" and os.geteuid() != 0, "Use an unprivileged Linux runner")
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    for name in list(os.environ):
        if name.startswith(("DOCKER_", "COMPOSE_", "BUILDX_")):
            del os.environ[name]
    os.environ["DOCKER_HOST"] = "unix:///var/run/docker.sock"
    with tempfile.TemporaryDirectory(prefix="shorebird-smoke-") as directory:
        work = Path(directory)
        print("Building the installer from the workspace's pinned server revision", flush=True)
        installer = work / "production.sh"
        bundle(ROOT, installer)
        revision = run("Read workspace gitlink", "git", "rev-parse", "HEAD:shorebird-server", cwd=ROOT)
        pins = run("Read committed public keys", "git", "show", f"{revision}:{PINS}", cwd=ROOT / "shorebird-server")
        key_ids = sorted("sha256:" + hashlib.sha256(base64.b64decode(line.strip(), validate=True)).hexdigest()
                         for line in pins.splitlines() if line.strip() and not line.lstrip().startswith("#"))
        systemd = subprocess.run(["systemctl", "--user", "show-environment"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
        if not systemd:
            print("No systemd user manager. Using manual mode for PostgreSQL", flush=True)
        state = work / "postgres"
        with postgres(work) as (url, db_socket, admin):
            with deployment(installer, state, "systemd" if systemd else "manual", "caddy", url) as endpoint:
                validate_caddy(state)
                _, token, _ = change_password(endpoint, state)
                status = endpoint.json("GET", UPDATER, token=token)
                require(key_ids and status["mode"] == "active" and not status.get("development_trust")
                        and sorted(status["trusted_key_ids"]) == key_ids and not status["auto_update"]
                        and status["current_version"] == (state / "bin/VERSION").read_text().strip(),
                        "PostgreSQL installation does not use the expected production updater and pins")
            state = work / "postgres-socket"
            refusal = wizard(installer, state, "manual", "http", "", "3", *db_socket, reject=True)
            require("PostgreSQL socket check failed" in refusal and not state.exists(),
                    "Expected the installer to reject a role with CREATEDB before installation")
            admin('ALTER ROLE :"owner" NOCREATEDB;')
            with deployment(installer, state, ingress="http", db_socket=db_socket) as endpoint:
                settings = (state / "server.env").read_text().splitlines()
                require("PGPASSFILE=/dev/null" in settings and "PGPASSWORD=" in settings,
                        "Socket deployment did not disable password fallback")
                credentials, _, _ = change_password(endpoint, state)
                wizard(installer, state, "stop")
                wizard(installer, state, "start")
                endpoint.ready("postgres")
                login(endpoint, credentials)
                require(admin("""SELECT EXISTS (
                    SELECT FROM pg_stat_activity WHERE datname = 'socket_test'
                    AND usename = :'owner' AND client_port = -1 AND backend_type = 'client backend'
                );""") == "t", "Expected an application connection over the PostgreSQL Unix socket")
                print("Verified PostgreSQL peer authentication and restart as the database owner", flush=True)
        state = work / "docker"
        with deployment(installer, state, "docker", "http") as endpoint:
            project = json.loads((state / "deployment.json").read_bytes())["project"]
            processes = run("Inspect Docker user", "docker", "top", project, "-eo", "pid,uid")
            require({int(row.split()[-1]) for row in processes.splitlines()[1:]} == {os.getuid()},
                    "Container must run as the unprivileged installer user")
            mapping = run("Inspect Docker ports", "docker", "port", project)
            require(len(mapping.splitlines()) == 1 and mapping.endswith(" -> 127.0.0.1:18081"),
                    "Docker must publish only the loopback backend")
            _, token, _ = change_password(endpoint, state)
            require(endpoint.json("GET", UPDATER, token=token)["mode"] == "managed_externally",
                    "Docker updater must report external management")
            inspect = ("docker", "inspect", "--format", "{{.Id}} {{.State.StartedAt}}", project)
            original = run("Identify running container", *inspect)
            change_default_email(installer, state)
            require(run("Check running container", *inspect) == original,
                    "Default email change restarted or replaced the container")
        print("Verified production pins, PostgreSQL, Caddy validation and nonroot HTTP-only Docker", flush=True)
        exercise(*fixture(work))


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        sys.exit(str(error))
    except Exception as error:
        # HTTP and subprocess exceptions can include sensitive URLs and arguments.
        sys.exit(f"Smoke test failed ({type(error).__name__})")
