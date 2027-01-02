# Deploy a public test server

The default deployment runs behind HAProxy on the same Linux host. HAProxy
keeps its public listeners and your certificate script keeps managing TLS.
Use `--mode standalone` only if you want Caddy to handle public HTTPS.

- Replace `user@host` with your SSH login and `updates.example.org` with a
  lowercase test hostname without a scheme, port or path. Point its A record and
  any AAAA record at the server.
- Use a non-root account with access to the local Docker socket
  (`/var/run/docker.sock`). Install Python 3.9+, OpenSSL 1.1.1+,
  [Docker Engine 28+](https://docs.docker.com/engine/network/port-publishing/)
  and the Docker Compose plugin (v2 or later). The server needs outbound
  access to pull images and download Go modules.

## Build once and deploy

From a clean workspace on CL6 with the `shorebird-server` submodule initialized,
build the installer into a new file. It bundles the server commit pinned by the
workspace's `HEAD` and excludes local server edits.

```sh
python3 scripts/build_public_test_server.py --output deploy-shorebird-test.py
```

Run one of the following deployments from the same directory. Keep the installer
for later use.

### Existing HAProxy (default)

```sh
ssh user@host 'python3 - updates.example.org' < deploy-shorebird-test.py
```

In `--mode haproxy`, the installer checks the HTTP backend at
`127.0.0.1:18081` with the public Host header. To use another loopback port,
add `--backend-port 18082` before the hostname. The installer leaves ports
80 and 443, HAProxy configuration and certificate renewal alone. The internal
connection to the Go server still uses TLS because protocol 3 requires it.

1. Ensure the existing certificate covers your test hostname. Keep the
   HTTP-to-HTTPS redirect and renewal rules in place.
2. On the server, open `~/.local/share/shorebird-test/haproxy.cfg`. Copy the
   `acl` and `http-request set-log-level silent` rules into your TLS-terminating
   HTTP frontend before any `use_backend` rules. This keeps signed URLs out of
   HAProxy request logs. Place the generated `use_backend` before any catch-all
   route. Add `backend shorebird_test` and its contents as a separate top-level
   section. Keep the dashboard on port 18080 out of the public route.
3. Validate the full configuration with your usual HAProxy command, such as
   `haproxy -c -f /etc/haproxy/haproxy.cfg`. Reload through your existing
   service manager only after validation passes.

### Standalone Caddy

Leave TCP 80 and 443 free and reachable for
[Caddy HTTPS](https://caddyserver.com/docs/automatic-https). Caddy requests
the public certificate and the installer checks HTTPS locally.

```sh
ssh user@host 'python3 - --mode standalone updates.example.org' < deploy-shorebird-test.py
```

## Verify the public origin

For `status` and `stop`, repeat any `--mode standalone` or `--backend-port`
option before the hostname. Check the containers and test DNS and TLS from
outside the server's network.

```sh
ssh user@host 'python3 - updates.example.org status' < deploy-shorebird-test.py
curl -fsSi https://updates.example.org/health
```

Expect HTTP 200 with `"status":"ok"`. Public DNS and standalone ACME issuance
have not been tested here.

## Change the initial password

Open the tunnel from your workstation and keep the SSH session open.

```sh
ssh -o ExitOnForwardFailure=yes -L 127.0.0.1:18080:127.0.0.1:18080 user@host
```

On the server, read the email and initial password privately from
`~/.local/share/shorebird-test/bootstrap.json`. Open
<http://127.0.0.1:18080/> on your workstation, sign in and complete the
mandatory password change. Sign out and sign back in with the new password.
Keep the bootstrap file in place. It records only the initial credentials.
Exit SSH when finished.

## Stop, back up and restart

```sh
ssh user@host 'python3 - updates.example.org stop' < deploy-shorebird-test.py
```

With the services stopped, back up the entire remote
`~/.local/share/shorebird-test/` directory privately. Preserve ownership and
permissions for the database, stored files, keys, credentials and Caddy state.
Repeat the original deployment command to reuse the data and keys. The state
directory is tied to its path, server source, hostname, mode and port. If
state is missing or inconsistent, restore the complete backup before retrying.

## Before testing updates

The installer starts with an empty app list in `selection-v3.json`. Each
release still needs signing configuration and enrollment before a client can
receive a patch. The [P4 live driver](HARDENING_P4_IMPLEMENTATION.md#commands-and-live-exit-conditions)
currently runs on loopback only. A healthy public endpoint does not establish
that a device can install an update.
