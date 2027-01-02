#!/usr/bin/env python3
"""Deploy an isolated Shorebird test server with a private dashboard."""

import argparse
import base64
import binascii
import fcntl
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

SOURCE_COMMIT = "__SOURCE_COMMIT__"
SOURCE_SHA256 = "__SOURCE_SHA256__"
SOURCE_B64 = "__SOURCE_TGZ_BASE64__"

CADDY = "caddy:2.11.9-alpine"
OWNER = "io.shorebird.test.state"
IDENTITIES = ("bootstrap.json", "server.env", "tls/ca.crt", "tls/server.crt", "tls/server.key")
DIRECTORIES = ("tls", "data", "data/storage", "caddy-data", "caddy-config")
DASHBOARD = 18080
TEST_PORT = 18443


class DeployError(Exception):
    pass


def validate_host(host, local_test=False):
    labels = host.split(".")
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if (len(host) > 247 or len(labels) < 2 or labels[-1].isdigit()
            or not all(re.fullmatch(label, part) for part in labels)):
        raise DeployError("Use a lowercase DNS hostname without a scheme, port or path.")
    if local_test and labels[-1] != "test":
        raise DeployError("--local-test requires a hostname ending in .test.")
    if not local_test and labels[-1] in {"test", "localhost", "local", "internal", "invalid", "example"}:
        raise DeployError("Use a public hostname, or --local-test with a .test hostname.")


def source_bytes():
    try:
        payload = base64.b64decode(SOURCE_B64, validate=True)
    except (binascii.Error, ValueError):
        raise DeployError("Invalid embedded source. Use a generated deployment script.") from None
    if hashlib.sha256(payload).hexdigest() != SOURCE_SHA256:
        raise DeployError("Embedded server source SHA-256 mismatch.")
    return payload


def extract_source(target):
    """Build from a fresh directory containing only the pinned source tree."""
    payload = source_bytes()
    if target.is_symlink() or not target.is_dir() or any(target.iterdir()):
        raise DeployError("The build directory must be empty.")
    roots = {"Dockerfile", "go.mod", "go.sum", "LICENSE-MIT", "LICENSE-APACHE", "VERSION"}
    seen = set()
    total = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
            for entry in archive:
                name = entry.name
                parts = name.split("/")
                tree = name.startswith(("cmd/server/", "internal/", "web/"))
                allowed = tree or name in roots
                if entry.isdir():
                    allowed = tree or name in {"cmd", "cmd/server", "web", "internal"}
                total += entry.size
                if (not allowed or name in seen or not (entry.isdir() or entry.isreg())
                        or any(p in {"", ".", ".."} for p in parts)
                        or "\\" in name or not name.isprintable() or entry.size < 0
                        or total > 32 * 1024 * 1024 or len(seen) >= 4096):
                    raise DeployError("Unsafe or unexpected embedded source member.")
                seen.add(name)
                dest = target / name
                directory = dest if entry.isdir() else dest.parent
                directory.mkdir(parents=True, exist_ok=True)
                # The pinned Dockerfile copies web assets into an image run as a different UID.
                while directory != target:
                    directory.chmod(0o755)
                    directory = directory.parent
                if not entry.isdir():
                    with archive.extractfile(entry) as src, dest.open("xb") as out:
                        shutil.copyfileobj(src, out)
                    dest.chmod(0o644)
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise DeployError("Cannot unpack embedded server source.") from exc
    if not {"Dockerfile", "go.mod", "go.sum", "cmd/server/main.go", "web/index.html"} <= seen:
        raise DeployError("Incomplete embedded server source.")


def haproxy_config(host, backend_port=18081):
    return f"""    # Add to the existing HTTPS frontend before broader routing rules.
    acl shorebird_test_host hdr(host) -i {host} {host}:443
    http-request set-log-level silent if {{ ssl_fc }} shorebird_test_host
    use_backend shorebird_test if {{ ssl_fc }} shorebird_test_host

# Add as a separate top-level backend.
backend shorebird_test
    mode http
    option httpchk
    http-check send meth GET uri /health ver HTTP/1.1 hdr Host {host}
    http-check expect status 200
    http-request set-header Host {host}
    http-request set-header X-Forwarded-Proto https
    server shorebird_local 127.0.0.1:{backend_port} check
"""


def caddyfile(host, local_test=False, mode="haproxy"):
    validate_host(host, local_test)
    standalone = mode == "standalone"
    tls = "tls internal" if standalone and local_test else ""
    https = "disable_redirects" if standalone else "off"
    listener = f"https://{host}:8443" if standalone else "http://:8080"
    fallback = ""
    if standalone:
        fallback = "https://:8443 {\n    respond 404\n}\n"
        if not local_test:
            fallback += "http://:8080 {\n    respond 404\n}\n"
    # Match before forwarding. Preserve the original path and grant query for the Go handlers.
    return f"""{{
    admin off
    auto_https {https}
    skip_install_trust
    http_port 8080
    https_port 8443
    servers {{
        protocols h1 h2
    }}
    log default {{
        output discard
    }}
}}

(upstream) {{
    reverse_proxy https://server:8443 {{
        header_up Host {host}
        header_up X-Forwarded-Host {host}
        header_up X-Forwarded-Proto https
        header_up -Forwarded
        header_up -X-Real-IP
        transport http {{
            tls_trust_pool file /etc/caddy/upstream.crt
            tls_server_name {host}
        }}
    }}
}}

(canonical) {{
    @ambiguous expression `{{http.request.orig_uri}}.matches('(?i)^[^?]*(//|/[.][.]?(/|[?]|$)|%(2e|2f|5c|25|00))')`
}}

{fallback}
{listener} {{
    {tls}
    import canonical
    @wrongHost not host {host}
    @devices {{
        method POST
        path /api/v1/patches/check /api/v1/patches/events /api/v1/patches/update-authority /api/v1/patches/key-challenges /api/v1/patches/key-redemptions
    }}
    @downloads {{
        method GET
        path_regexp downloads ^/(health|storage/dl/(patches|releases)/[^/]+(/[^/]+)*|api/v1/patch-assets/[A-Za-z0-9_-]+/(manifest[.]json|[0-9a-f]+))$
    }}
    @uploads {{
        method PUT POST
        path_regexp uploads ^/storage/upload/(patches|releases)/[^/]+(/[^/]+)*$
    }}
    @build {{
        method PUT
        path /api/v1/build-transfers
    }}
    route {{
        respond @wrongHost 404
        respond @ambiguous 404
        handle @devices {{
            import upstream
        }}
        handle @downloads {{
            import upstream
        }}
        handle @uploads {{
            import upstream
        }}
        handle @build {{
            import upstream
        }}
        respond 404
    }}
}}

http://:18080 {{
    import canonical
    @local host localhost 127.0.0.1
    @registration path /auth/register* /auth/verify-email* /auth/sso/*
    route {{
        respond @ambiguous 404
        respond @registration 404
        handle @local {{
            import upstream
        }}
        respond 404
    }}
}}
"""


def compose_config(host, local_test, project, mode="haproxy", backend_port=18081):
    validate_host(host, local_test)
    ports = [f"127.0.0.1:{TEST_PORT}:8443"] if local_test else ["80:8080", "443:8443"]
    if mode == "haproxy":
        ports = [f"127.0.0.1:{backend_port}:8080"]
    labels = {OWNER: project}
    common = {
        "user": f"{os.getuid()}:{os.getgid()}",
        "labels": labels,
        "restart": "unless-stopped",
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "read_only": True,
        "tmpfs": ["/tmp:mode=1777"],
    }
    server = {
        **common,
        # A changed bind-mounted file alone does not trigger Compose recreation.
        "labels": {**labels, "io.shorebird.test.selection": "${SHOREBIRD_TEST_CONFIG_SHA:-}"},
        "build": {"context": "${SHOREBIRD_TEST_BUILD_CONTEXT:-./source}", "labels": labels},
        "env_file": ["./server.env"],
        "environment": {
            "SERVER_HOST": "0.0.0.0", "SERVER_PORT": "8443",
            "SERVER_BASE_URL": f"https://{host}", "SERVER_SELF_UPDATE": "off",
            "SERVER_TLS_CERT_FILE": "/run/server.crt", "SERVER_TLS_KEY_FILE": "/run/server.key",
            "SHOREBIRD_SELECTION_V3_CONFIG": "/run/selection-v3.json",
            "DB_DRIVER": "sqlite", "DB_PATH": "/app/data/shorebird.db",
            "STORAGE_DRIVER": "local", "STORAGE_LOCAL_DIR": "/app/data/storage",
        },
        "volumes": ["./data:/app/data", "./tls/server.crt:/run/server.crt:ro",
                    "./tls/server.key:/run/server.key:ro",
                    "./selection-v3.json:/run/selection-v3.json:ro"],
    }
    caddy = {
        **common,
        "image": CADDY,
        "depends_on": ["server"],
        "ports": ports + [f"127.0.0.1:{DASHBOARD}:18080"],
        "volumes": ["./Caddyfile:/etc/caddy/Caddyfile:ro", "./tls/ca.crt:/etc/caddy/upstream.crt:ro",
                    "./caddy-data:/data", "./caddy-config:/config"],
    }
    return {"name": project, "services": {"server": server, "caddy": caddy},
            "networks": {"default": {"labels": labels}}}


def command(*args, timeout=60):
    # Compose errors and validation output may contain expanded environment secrets.
    env = {k: v for k, v in os.environ.items() if not k.startswith(("COMPOSE_", "DOCKER_", "BUILDX_"))}
    try:
        result = subprocess.run(args, check=True, stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, timeout=timeout, env=env)
    except (OSError, subprocess.SubprocessError) as exc:
        raise DeployError(f"{args[0]} failed. Check prerequisites and the deployment step above.") from exc
    return result.stdout.strip()


def docker(*args, timeout=60):
    return command("docker", "--host", "unix:///var/run/docker.sock", *args, timeout=timeout)


def generate_tls(tls, host):
    # Only Caddy needs to trust this CA. Discard its signing key once the leaf is issued.
    with tempfile.TemporaryDirectory(dir=tls) as temp:
        ca_key, csr, ext = (Path(temp) / name for name in ("ca.key", "server.csr", "server.ext"))
        ext.write_text("basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n"
                       f"subjectAltName=DNS:{host}\n")
        command("openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-sha256",
                "-days", "3650", "-subj", "/CN=Shorebird test upstream CA",
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
                "-keyout", ca_key, "-out", tls / "ca.crt")
        command("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-subj", "/CN=Shorebird test server", "-keyout", tls / "server.key", "-out", csr)
        command("openssl", "x509", "-req", "-in", csr, "-CA", tls / "ca.crt", "-CAkey", ca_key,
                "-set_serial", "1", "-days", "1825", "-sha256", "-extfile", ext, "-out", tls / "server.crt")
        command("openssl", "verify", "-CAfile", tls / "ca.crt", "-verify_hostname", host, tls / "server.crt")
    for path in tls.iterdir():
        path.chmod(0o600)


def private(path, directory=False):
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise DeployError(f"Missing deployment state at {path}. Restore the existing state.") from None
    mode = stat.S_IFDIR | 0o700 if directory else stat.S_IFREG | 0o600
    if info.st_uid != os.getuid() or info.st_mode != mode or (not directory and info.st_nlink != 1):
        raise DeployError(f"Expected a private, owner-only {'directory' if directory else 'file'} at {path}.")


def write_private(path, content):
    with path.open("x", encoding="utf-8") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(content if isinstance(content, str) else json.dumps(content, indent=2) + "\n")


def identity_hashes(state):
    hashes = {}
    for name in IDENTITIES:
        private(state / name)
        hashes[name] = hashlib.sha256((state / name).read_bytes()).hexdigest()
    return hashes


def read_json(path):
    private(path)
    try:
        data = json.loads(path.read_bytes())
        if isinstance(data, dict):
            return data
    except (ValueError, UnicodeError):
        pass
    raise DeployError(f"Invalid private state in {path}.")


def check_database(state):
    marker = state / "database.ready"
    database = state / "data/shorebird.db"
    if marker.exists() or marker.is_symlink():
        private(marker)
    elif not database.exists() and not database.is_symlink():
        return
    try:
        info = database.lstat()
    except FileNotFoundError:
        raise DeployError("SQLite database missing. Restore the existing deployment.") from None
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_size == 0:
        raise DeployError("Unexpected SQLite database file. Check the deployment state.")


def initialize(state, host, local_test, mode="haproxy", backend_port=18081, *, deploying=True):
    validate_host(host, local_test)
    private(state, directory=True)
    manifest = state / "deployment.json"
    origin = f"https://{host}"
    info = {"host": host, "local_test": local_test, "source": SOURCE_SHA256, "state": str(state),
            "mode": mode, "backend_port": backend_port}
    if not any(state.iterdir()):
        project = "shorebird-test-" + secrets.token_hex(10)
        with tempfile.TemporaryDirectory(dir=state) as tmp:
            root = Path(tmp)
            for name in DIRECTORIES:
                (root / name).mkdir(mode=0o700)
            generate_tls(root / "tls", host)
            email = f"admin@{host}"
            password = secrets.token_urlsafe(32)
            signing = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
            write_private(root / "bootstrap.json", {"email": email, "password": password})
            write_private(root / "server.env",
                          f"JWT_SECRET={secrets.token_urlsafe(48)}\nPATCH_SIGNING_MASTER_KEY={signing}\n"
                          f"DEFAULT_ADMIN_EMAIL={email}\nDEFAULT_ADMIN_PASSWORD={password}\n")
            write_private(root / "selection-v3.json", {"audience": origin, "apps": {}})
            write_private(root / "Caddyfile", caddyfile(host, local_test, mode))
            write_private(root / "compose.json", compose_config(host, local_test, project, mode, backend_port))
            if mode == "haproxy":
                write_private(root / "haproxy.cfg", haproxy_config(host, backend_port))
            info.update(project=project, identities=identity_hashes(root))
            for path in root.iterdir():
                path.rename(state / path.name)
            write_private(manifest, info)
        return project

    saved = read_json(manifest)
    project = saved.get("project")
    if (not isinstance(project, str) or not re.fullmatch(r"shorebird-test-[0-9a-f]{20}", project)
            or any(saved.get(k) != v for k, v in info.items())):
        raise DeployError("State belongs to another deployment. Use the original host, script and directory.")
    for name in DIRECTORIES:
        private(state / name, directory=True)
    if deploying:
        check_database(state)
    if identity_hashes(state) != saved.get("identities"):
        raise DeployError("Deployment credentials or TLS identities changed. Restore the existing state.")
    selection = read_json(state / "selection-v3.json")
    if selection.get("audience") != origin or not isinstance(selection.get("apps"), dict):
        raise DeployError("Check the audience and apps in selection-v3.json.")
    private(state / "Caddyfile")
    if ((state / "Caddyfile").read_text() != caddyfile(host, local_test, mode)
            or read_json(state / "compose.json") != compose_config(host, local_test, project, mode, backend_port)):
        raise DeployError("Managed Compose or Caddy configuration changed. Refusing to replace it.")
    if mode == "haproxy":
        private(state / "haproxy.cfg")
        if (state / "haproxy.cfg").read_text() != haproxy_config(host, backend_port):
            raise DeployError("Managed HAProxy snippet changed. Refusing to replace it.")
    return project


def check_project(state, project):
    """Refuse to adopt a different Compose project, even after a state copy."""
    selector = f"label=com.docker.compose.project={project}"
    running = False
    ids = docker("ps", "-aq", "--filter", selector).split()
    for cid in ids:
        labels = json.loads(docker("inspect", "--format", "{{json .Config.Labels}}", cid))
        service = labels.get("com.docker.compose.service")
        if (labels.get(OWNER) != project or service not in {"server", "caddy"}
                or labels.get("com.docker.compose.project.working_dir") != str(state)):
            raise DeployError("A different container uses this Compose project. Nothing was stopped.")
        if service == "caddy" and docker("inspect", "--format", "{{.State.Running}}", cid) == "true":
            running = True
    for network in docker("network", "ls", "-q", "--filter", f"name=^{project}_default$").split():
        labels = json.loads(docker("network", "inspect", "--format", "{{json .Labels}}", network))
        if not labels or labels.get(OWNER) != project:
            raise DeployError("A different Docker network uses this project name.")
    image = f"{project}-server"
    if docker("image", "ls", "-q", image):
        labels = json.loads(docker("image", "inspect", "--format", "{{json .Config.Labels}}", image))
        if not labels or labels.get(OWNER) != project:
            raise DeployError("A different Docker image uses this project name.")
    return running


def check_ports(local_test, running=False, mode="haproxy", backend_port=18081):
    if running:
        return
    binds = [("127.0.0.1", DASHBOARD)]
    if mode == "haproxy":
        binds.append(("127.0.0.1", backend_port))
    elif local_test:
        binds.append(("127.0.0.1", TEST_PORT))
    else:
        binds.extend([("0.0.0.0", 80), ("0.0.0.0", 443)])
    for address, port in binds:
        try:
            with socket.socket() as probe:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                probe.bind((address, port))
        except PermissionError:
            # A normal user may be unable to bind even a free privileged port.
            if port >= 1024:
                raise DeployError(f"Cannot bind TCP port {port}.") from None
            for table in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")):
                if table.exists():
                    for row in table.read_text().splitlines()[1:]:
                        fields = row.split()
                        if fields[3] == "0A" and int(fields[1].split(":")[1], 16) == port:
                            raise DeployError(f"TCP port {port} is occupied.")
        except OSError:
            raise DeployError(f"TCP port {port} is occupied or unavailable.") from None


def health(port, host, *, tls=False, ca=None):
    # Connect locally to avoid proxy settings and hairpin NAT. Verify public SNI and Host.
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.connect()
        if tls:
            context = ssl.create_default_context(cafile=ca)
            conn.sock = context.wrap_socket(conn.sock, server_hostname=host)
        conn.request("GET", "/health", headers={"Host": host, "Connection": "close"})
        response = conn.getresponse()
        return response.status == 200 and json.loads(response.read(4096)) == {
            "status": "ok", "backend": {"database": "sqlite", "storage": "Local filesystem"}
        }
    except (ValueError, OSError, http.client.HTTPException):
        return False
    finally:
        conn.close()


def wait_ready(state, args):
    standalone = args.mode == "standalone"
    port = (TEST_PORT if args.local_test else 443) if standalone else args.backend_port
    ca = state / "caddy-data/caddy/pki/authorities/local/root.crt" if standalone and args.local_test else None
    deadline = time.monotonic() + (180 if standalone and not args.local_test else 60)
    while time.monotonic() < deadline:
        if health(DASHBOARD, "127.0.0.1"):
            marker = state / "database.ready"
            if not marker.exists():
                write_private(marker, "initialized\n")
            check_database(state)
            if health(port, args.host, tls=standalone, ca=ca):
                return
        time.sleep(2)
    hint = " Check DNS and ACME reachability on ports 80 and 443." if standalone and not args.local_test else ""
    raise DeployError(f"Readiness timed out.{hint} Check status and rerun with the same state.")


def deploy(state, args):
    fresh = not any(state.iterdir())
    if fresh:
        if args.action != "deploy":
            raise DeployError("No deployment found for this state directory.")
        check_ports(args.local_test, False, args.mode, args.backend_port)
    project = initialize(state, args.host, args.local_test, args.mode, args.backend_port,
                         deploying=args.action == "deploy")
    running = check_project(state, project)
    compose = ("compose", "--env-file", "/dev/null", "--project-name", project, "--file", state / "compose.json")
    if args.action == "status":
        print(docker(*compose, "ps", "--all"))
        return
    if args.action == "stop":
        docker(*compose, "stop", "caddy", "server")
        print(f"Stopped {project}. State retained in {state}.")
        return
    if not fresh:
        check_ports(args.local_test, running, args.mode, args.backend_port)
    os.environ["SHOREBIRD_TEST_CONFIG_SHA"] = hashlib.sha256((state / "selection-v3.json").read_bytes()).hexdigest()
    # A disconnect may interrupt cleanup. Never reuse or remove an older build directory.
    with tempfile.TemporaryDirectory(prefix="source-", dir=state) as source:
        os.environ["SHOREBIRD_TEST_BUILD_CONTEXT"] = source
        extract_source(Path(source))
        print(f"Validating Caddy for {args.host} ({args.mode})...", flush=True)
        docker(*compose, "run", "--rm", "--no-deps", "-T", "caddy", "caddy", "validate",
               "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile", timeout=300)
        print(f"Building Shorebird server {SOURCE_COMMIT}...", flush=True)
        docker(*compose, "build", "server", timeout=1800)
        print("Starting services and checking both listeners...", flush=True)
        docker(*compose, "up", "--detach", "--no-build", "--pull", "never", timeout=180)
    wait_ready(state, args)
    if args.mode == "haproxy":
        print(f"HTTP backend ready at http://127.0.0.1:{args.backend_port} with Host {args.host}.")
        print(f"Merge {state / 'haproxy.cfg'} into your existing HTTPS configuration.")
        print(f"After HAProxy is configured, verify externally with curl --fail https://{args.host}/health")
    elif args.local_test:
        print(f"Local HTTPS test listener ready on 127.0.0.1:{TEST_PORT} for {args.host}.")
    else:
        print(f"Verified https://{args.host}/health locally. Check reachability from another network.")
    print(f"Forward 127.0.0.1:{DASHBOARD} over SSH for the dashboard.")
    print(f"Initial credentials are in {state / 'bootstrap.json'}. Change the password at first login.")
    print(f"Configure per-app Protocol 3 trust and delivery in {state / 'selection-v3.json'}.")


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, epilog="Requires non-root Linux, local Docker Engine 28+, Compose v2+ and OpenSSL.")
    parser.add_argument("host", help="lowercase public hostname, without https:// or a port")
    parser.add_argument("action", nargs="?", default="deploy", choices=("deploy", "status", "stop"))
    parser.add_argument("--state-dir", type=Path, default=Path.home() / ".local/share/shorebird-test",
                        help="private persistent directory (default ~/.local/share/shorebird-test)")
    parser.add_argument("--mode", choices=("haproxy", "standalone"), default="haproxy",
                        help="HTTP behind local HAProxy (default), or public Caddy HTTPS with ACME")
    parser.add_argument("--backend-port", type=int, help="HAProxy loopback HTTP port (default 18081)")
    parser.add_argument("--local-test", action="store_true", help="loopback only with a .test host, no ACME")
    args = parser.parse_args()
    validate_host(args.host, args.local_test)
    if args.backend_port is not None:
        if (args.mode != "haproxy" or not 1024 <= args.backend_port <= 65535 or args.backend_port == DASHBOARD):
            parser.error("--backend-port requires haproxy mode and a port from 1024 to 65535 other than 18080")
    else:
        args.backend_port = 18081
    source_bytes()
    if not sys.platform.startswith("linux") or os.getuid() == 0:
        raise DeployError("Run as a non-root Linux user with local Docker access.")
    os.umask(0o077)
    state = args.state_dir.expanduser().absolute()
    if state.resolve() != state or not str(state).isprintable() or any(c in str(state) for c in ":$,"):
        raise DeployError("Use a direct state directory path without symlinks, '..', ':', '$' or ','.")
    print("Checking local Docker Engine and Compose...", flush=True)
    engine = docker("version", "--format", "{{.Server.Version}}")
    compose = docker("compose", "version", "--short")
    if not re.match(r"^\d+\.", engine) or int(engine.split(".")[0]) < 28:
        raise DeployError("Docker Engine 28+ is required for loopback port isolation.")
    if not re.match(r"^v?\d+\.", compose) or int(compose.lstrip("v").split(".")[0]) < 2:
        raise DeployError("Docker Compose plugin v2+ is required.")
    if args.action == "deploy":
        state.mkdir(parents=True, mode=0o700, exist_ok=True)
    private(state, directory=True)
    fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise DeployError("Another deployment is using this state directory.") from None
        deploy(state, args)
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        main()
    except (DeployError, OSError, ValueError) as error:
        print(f"Deployment failed. {error}", file=sys.stderr)
        sys.exit(1)
