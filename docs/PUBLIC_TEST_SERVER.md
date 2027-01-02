# Deploy a Linux test server

Copy [the verified installer](#get-the-installer) to an x86-64 or ARM64 Linux
host. Use a non-root account with Bash 4+, GNU coreutils, GNU tar, gzip,
OpenSSL 1.1.1+, the system CA certificates, `cmp`, `curl`, `flock`, `jq` and
`sed`. From the directory containing the file, run this command to install
or manage it.

```bash
bash deploy-shorebird-test.sh
```

The wizard asks for your settings. You can use your existing HAProxy and
public certificate renewal process. The Go server serves the dashboard
(`/dashboard`) and API (`/api/v1`) on one loopback port. Docker is optional.

## Get the installer

If someone built the installer for you, confirm its SHA-256 with the builder
over a trusted channel **before running it**. Run `sha256sum deploy-shorebird-test.sh`
on Linux and compare the result. Only the script is needed to install.
A checksum from the same untrusted download cannot authenticate the script.

To build it yourself on macOS or Linux, use a trusted workspace checkout
with the `shorebird-server` submodule initialized. You need Git, Bash, tar,
gzip, base64, sha256sum or shasum, Go 1.26.10 and access to the required Go
modules. Run this command at the workspace root. Both output names must be
unused.

```bash
bash scripts/build_public_test_server.sh --output deploy-shorebird-test.sh
```

The builder writes the script and `deploy-shorebird-test.sh.sha256`. It uses
the local Bash wizard and packages both Linux binaries and dashboard files
from the server commit recorded in the workspace's `HEAD`. Local edits to
the server submodule are excluded. This initial source build is unsigned.
The production public keys compiled into it verify subsequent server updates.
If you need a signed release from the first install, use the
[server release installer](RELEASE_KEYS.md#server-releases).

## Choose the settings

For public HTTPS, point the DNS name at the proxy host. Have your full
origin ready, for example `https://updates.example.org`. Use lowercase DNS
and omit `:443`, paths and trailing slashes. If you use a custom public port,
include it in the URL and choose a different port for the backend.
Enter a menu number or press Enter for the displayed default. In an
interactive terminal the wizard prompts again if an answer is invalid.

1. Choose how to run the server. `systemd` uses a user service and needs a
   working user manager. Ask the host administrator to enable lingering if
   the service must run before login and after logout. `manual` starts a
   background process that you manage yourself. It has no automatic start
   at boot. For `docker`, see [Docker requirements](#docker-requirements).
2. Select `haproxy` for an existing proxy, `caddy` for standalone HTTPS, or
   `http` for local testing. Pick a free loopback port from 1024 through
   65535 (default `18081`).
   For HTTPS, enter the public origin. HTTP uses `http://127.0.0.1:18081`
   with your chosen port. HTTP has no proxy access filters, protocol 3 or
   GitHub Actions OIDC. Use it only on a machine with trusted local users.
3. Choose `sqlite` for a local file, `postgres` for an existing PostgreSQL URL
   or [`socket` for local PostgreSQL](#local-postgresql-over-a-unix-socket)
   on a native install. For `postgres`, enter the URL at the hidden prompt,
   percent-encoding reserved characters in the credentials. Give the service
   permission to run migrations. Docker needs a network address reachable
   from inside the container.
4. Choose a single folder name under `data/` (default `storage`, no spaces
   or slashes). Type the email you want for the first administrator or
   press Enter to accept the suggestion. It defaults to `admin@` plus your
   public hostname, or `admin@localhost.test` for local HTTP. To suggest
   another address, run `DEFAULT_ADMIN_EMAIL=owner@example.org bash deploy-shorebird-test.sh`.
   You can still type a different address. The wizard rejects an invalid
   suggestion. Native installs also ask whether to install stable server
   updates automatically. If enabled, the server checks on startup and daily.
   The default is off.
5. Review the settings and answer `y` to proceed. The default is to cancel.

The default state directory is `~/.local/share/shorebird-test/`. If you use
`--state-dir`, use the same absolute path without symlinks on every run.
For a separate installation, choose a new directory and a free port.
Paths below are relative to the state directory.

### Local PostgreSQL over a Unix socket

For `systemd` or `manual`, install `psql` and ask the database administrator
to prepare a dedicated login role and an empty database it owns. Use local
peer authentication for the Linux service account. For example, run the
wizard as `shorebird` with the matching PostgreSQL role `shorebird`. The role
needs `USAGE` and `CREATE` on its current schema and ownership of any existing
application tables and sequences. Leave superuser, database creation, role
creation, replication and row security bypass disabled.

Choose `3` (`socket`). The defaults are `/var/run/postgresql`, port `5432`,
your Linux username and database `shorebird_test`. The wizard checks the
connection and permissions with a read-only query. It ignores passwords
and `.pgpass`. The server runs migrations after you confirm installation.

### Docker requirements

Use a local Docker Engine 28 or newer. Earlier releases could expose
[ports published to loopback](https://docs.docker.com/engine/network/port-publishing/)
to other machines on the local network. The non-root account needs access
to `/var/run/docker.sock`. The [Docker group grants root-level privileges](https://docs.docker.com/engine/install/linux-postinstall/).
Choose native mode if that access is inappropriate for the service account.

## Connect the proxy

For either HTTPS option, run the proxy on the server host. The wizard
generates a private CA and a certificate for the loopback TLS connection.
Give the proxy only the public CA certificate, `tls/ca.crt`. Keep the server
key and the rest of the state directory private. The wizard deletes
the CA signing key after issuing the backend certificate. Plan to replace
the backend certificate and proxy trust together before the certificate
expires in five years. Public certificate renewal is independent.

### Existing HAProxy

If your frontend routes TLS by SNI in TCP mode, use the
[TCP router example](#existing-tcp-sni-router) below. For an HTTP frontend
that terminates TLS, ensure its certificate covers the chosen host.
Keep your listeners, renewal script and HTTP redirects in place. The
installer leaves HAProxy untouched.

1. Have the proxy administrator copy `tls/ca.crt` to
   `/etc/haproxy/shorebird-test-ca.crt` where HAProxy can read it.
2. Open the generated `haproxy.cfg`. Merge the frontend rules into the
   existing HTTPS frontend in HTTP mode. Put the ACL and log rule before
   any `use_backend` rules, then the generated route before any catch-all.
   Add the backend as a separate top-level section. Route the entire host
   so the dashboard, authentication, uploads and API use the same origin.
3. Validate the complete configuration, for example with
   `haproxy -c -f /etc/haproxy/haproxy.cfg`. Reload through your usual
   service manager after validation succeeds. See the
   [HAProxy configuration manual](https://docs.haproxy.org/3.2/configuration.html)
   for backend TLS and host matching.

#### Record the client IP

New manual and systemd installations with HAProxy set
`SERVER_TRUSTED_PROXY_IP=127.0.0.1`. Docker, Caddy and direct HTTP
installations leave it unset. The server accepts one `X-Forwarded-For`
address only from that exact TCP peer. It records the peer address if
the header is missing, invalid or contains multiple addresses.

Keep `http-request set-header X-Forwarded-For %[src]` in the HAProxy
backend so it replaces any client-supplied value. Check the frontend,
backend and inherited defaults for `option forwardfor`. Disable it on
this route to avoid appending a second address. Only enable trust when
all processes that can connect from the configured IP are trusted.

For an existing native installation, verify the proxy rules first, then
follow [Change a protected environment setting](#change-a-protected-environment-setting)
to add `SERVER_TRUSTED_PROXY_IP=127.0.0.1` to `server.env` and update
its checksum. Existing sessions keep their original IP. Sign out and
sign in through the public URL to check the new session in **Account**.

#### Existing TCP SNI router

Copy the private CA's public certificate as in step 1 above. Keep the
router's existing `tcp-request inspect-delay` and
`tcp-request content accept if { req.ssl_hello_type 1 }`. Insert this
route in the TCP frontend before any wildcard or catch-all route.

```haproxy
    acl updates_https dst_port 443
    acl updates_sni req.ssl_sni -i updates.example.org
    use_backend updates_tcp if updates_https updates_sni
```

Choose an unused loopback port (here `29445`) distinct from the Go server
port. Add these sections under neutral defaults so the TCP hop inherits
no `proto h1`. Use the existing wildcard PEM path and leave certificate
renewal unchanged. The paired PROXY protocol settings preserve the client IP.

```haproxy
backend updates_tcp
    mode tcp
    server local_tls 127.0.0.1:29445 send-proxy

frontend updates_tls
    mode http
    bind 127.0.0.1:29445 accept-proxy ssl crt /path/to/wildcard.pem
    http-request set-log-level silent
    acl updates_host req.fhdr(host) -i updates.example.org updates.example.org:443
    http-request deny unless updates_host
    default_backend shorebird_test
```

Append the generated `backend shorebird_test` unchanged, including its
access filters and TLS verification. Back up the active configuration.
Validate the complete candidate with `haproxy -c -f /path/to/candidate.cfg`
before installing it and gracefully reloading HAProxy. From outside the
host, run `curl -v https://updates.example.org/health`. Check for HTTP 200,
successful certificate verification and the expected wildcard certificate
and expiry. Repeat after renewal to confirm the listener serves the new
certificate.

### Standalone Caddy

Choose this on a host with ports 80 and 443 available to Caddy. Point DNS
at the host and allow inbound connections for
[automatic HTTPS](https://caddyserver.com/docs/automatic-https). Install
Caddy separately. Have its administrator copy `tls/ca.crt` to
`/etc/caddy/shorebird-test-ca.crt` and install the generated `Caddyfile`.
Validate the configuration before starting or reloading Caddy. Its
[reverse proxy](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)
uses the private CA to verify the backend. This standalone configuration
discards the default Caddy log to keep signed URLs private. Avoid merging
its global logging block into a shared Caddy service.

## Sign in and verify access

The generated proxy rules block public registration, legacy verification
routes under `/auth/verify-email`, SSO, password resets, maintenance and
the local update endpoint. Signed-in users can still change their passwords.
Anyone who can reach the proxy can reach dashboard sign-in and the public
API. Restrict access to your test audience while setting up the account.
Keep signed URLs, credentials and tokens out of access logs.

The wizard checks only the loopback backend. Open `/health` at the configured
origin from a client and expect HTTP 200 with `"status":"ok"`. For public
HTTPS, check the certificate and DNS from outside the host.

Open `/dashboard` at the same origin. For a new database, read the initial
email and password privately from `bootstrap.json`. Sign in, enter the new
password twice and choose **Update password**. Keep the file
in place as a record of the initial credentials. Bootstrap runs only when
the users table is empty. Changing the file cannot reset a password and
restarting after an email change does not recreate the original account.

Older binaries may create an administrator if they cannot find the saved
default address. After a successful update trial, the built-in updater
blocks rollback to binaries with that older bootstrap policy.
Before a manual downgrade, use
[option 5](#change-the-default-administrator-email) on the current server
to match the default to an existing administrator's sign-in address. If
you change the default, **stop and start the entire native service before
downgrading**. Restarting only the server child keeps the supervisor's old
environment. For Docker, recreate the container with the updated
`server.env` before downgrading. Otherwise an older binary could create
an extra administrator with the original password.

### Configure accounts and email

Keep the HAProxy or Caddy registration block in place. Both public password
registration and SSO registration default to off on fresh installs and on
the first upgrade that applies the account security migration. Confirm both
are off in **Settings**. The new dashboard accepts invitations and confirms
mailboxes through `POST /auth/invitations/accept` and
`POST /auth/email/confirm`. Neither requires opening `/auth/register`.

New installations generate an independent `SMTP_MASTER_KEY` in `server.env`.
Keep this file at mode `0600` and protect its backup. A database restore
needs the matching key to read saved SMTP settings. If you have an older
installation, rerunning the wizard preserves its environment. Schedule a
separately authorized maintenance window. Back up the data, install the
matching server and dashboard and provision any missing key. Follow the
[environment change procedure](#change-a-protected-environment-setting).
A binary-only update does not install the new dashboard files.

1. In **Settings**, open **Outgoing email (SMTP)**. Use STARTTLS on port 587
   or implicit TLS on port 465. Save, send a test email and confirm receipt.
2. In **Account**, open **Two-step verification**. Add a passkey or enable
   email codes for your administrator account. Enter your current password
   and tick the box to confirm enrollment for the displayed address.
   Approve the device prompt or enter the emailed code. Save the recovery codes and
   test a new sign-in before closing your current session. Choose HTTPS
   for passkeys. The wizard’s HTTP origin uses the IP address `127.0.0.1`,
   which the server excludes from passkey enrollment.
3. In **Users**, choose **Invite user**. The recipient has 24 hours to set
   a password using the emailed link. For a pending verification, choose
   **Resend verification**.

To change your sign-in address, sign in with any enrolled second factor.
Open `/account` and choose **Sign-in details** > **Change email**.
Enter the new address and current password, then choose
**Send code**. Working SMTP is required. Enter the code from the new mailbox
and choose **Verify and change email**. Your numeric user ID and active sessions
stay the same. Restart pending two-step sign-ins or enrollments.

In **Users**, choose **Grant server admin** for a verified account or
**Revoke server admin** to remove access. Check the address and user ID
before confirming. At least one verified server administrator must remain.

If delivery is blocked, a global administrator can confirm the user's
identity and address through another trusted channel. For a new user,
choose **Invite user** > **Create private link** and give the link directly
to the recipient. It appears once and expires in an hour. If a pending
account's address is correct, choose **Mark verified**.

If the user needs a different address and cannot receive a code, a verified
global administrator can use **Users** > **Change email** without SMTP.
This works for pending and verified accounts, including your own. Check the
user ID and current address. Independently confirm the user's identity and
control of the new address. Enter the new address and your own administrator
password, tick the confirmation box and choose **Change and verify email**.
The server logs each recovery action.

This change revokes the user's managed sessions and refresh tokens. Changing
your own address signs you out. Legacy access tokens without a server-side
session remain valid until expiry. The user keeps their ID, password, roles,
memberships, API keys, passkeys and recovery codes. Email codes go to the new
address. Before proceeding, check that mail delivery works there or that the
user has another way to complete two-step verification.

If a user loses every second factor and all recovery codes, a global
administrator can choose **Users** > **Reset 2FA** after confirming the
user's identity and email address. Enter your own administrator password
and confirm. The reset revokes the user’s server-managed sessions, including
your current login if you reset your own account. Ask the user to sign in
again, enroll a new factor and save the new recovery codes.

See the [account security guide](../shorebird-server/docs/ACCOUNT_SECURITY.md)
for SMTP environment settings, key storage, CLI sign-in and recovery.

## Manage the installation

Rerun `bash deploy-shorebird-test.sh` as the same account and choose
`status`, `stop` or `start`. The wizard reuses the installed files and data.
For systemd, `stop` leaves the unit enabled for the next user session.
Use `systemctl --user status` with the generated unit name and
`journalctl --user -u` with that name to inspect its logs. In manual mode
check `server.log`.

Back up the database before updating. Automatic rollback restores only the
executable. For a native update, start the server, rerun the wizard and
choose `update`. Enter the path to a newer signed server update ZIP for the
host architecture and confirm. The server checks the signature against its
pinned keys. A local upload can install a signed prerelease even on the
stable channel.
The wizard waits for restart and a five-minute health trial. A global
administrator can inspect settings and trial status at
`GET /api/v1/admin/server/update`. See
[server self-update](../shorebird-server/docs/SELF_UPDATE.md) for scheduling,
rollback and the signed ZIP format.

Keep the update journal in `bin/`. If a signed update rotates the trusted
keys, the wizard checks the running version and executable hash against the
journal before reporting the server ready.

Docker disables self-update. The wizard builds a local image from the bundled
files. To replace it, stop the deployment and back it up first. Identify the
container by the `project` value in `deployment.json`. Remove only that stopped
container and its corresponding `:local` image. Replace `bin/shorebird-server`
and `web/` with verified matching files, then choose `start` to rebuild.

Stopping preserves the data. For a consistent backup, stop the server and
save the entire state directory privately, preserving ownership and permissions.
Include `server.env`, keys, update state, SQLite and stored files. Back up
an external PostgreSQL database separately at the same point in time.
Keep proxy configuration and public certificate state with your usual proxy
backups. Restore matching data and keys together before restarting.

### Change the default administrator email

For an existing user's sign-in address, use [**Change email** in **Account**
or **Users**](#configure-accounts-and-email). The installer only sets the
default for a database with no users. Changing it leaves every account,
password and session intact.

1. Leave the server running. Rerun `bash deploy-shorebird-test.sh` with
   the same state directory. Choose **5 change default administrator email**.
2. Type the new default or press Enter to keep the saved address. Review
   both addresses and answer `y` to save. The default is to cancel.
3. The wizard verifies the saved identities and checks that the running
   server reports `bootstrap_empty_only: true` at `GET /auth/public-settings`.
   If the server lacks this protection, upgrade first. On native installs,
   wait for any signed update trial to finish.

The wizard saves `DEFAULT_ADMIN_EMAIL` in `server.env`, updates the email
in `deployment.json` and replaces only the `server.env` checksum in
`identities.sha256`. It preserves the original `bootstrap.json` for your
records. If the change is interrupted, rerun the wizard to restore the
previous settings before restarting.

The current process keeps its environment. A native service reads the new
default after a full stop and start. Docker reads it only when you recreate
the container with the updated `server.env`. Restarting the same container
keeps its old environment. Option 5 leaves the service and container running.

### Change a protected environment setting

The wizard checks `server.env`, `bootstrap.json` and, for HTTPS, the TLS
files against `identities.sha256` before starting the server. The systemd
unit also checks them at startup. If a checksum changes unexpectedly,
restore the matching files from a trusted backup. Only update a checksum
for a change you made and verified.

1. Choose `stop`, confirm the server is stopped and back up the state.
   For Docker, remove only this deployment's stopped container so the
   replacement reads the updated environment.
2. In the state directory, run `sha256sum --check --strict identities.sha256`.
   All entries must pass before you edit anything. Confirm the intended
   database and its backup because startup runs migrations.
3. Use a private editor to make only the approved change to `server.env`.
   For a PostgreSQL URL correction, percent-encode reserved characters in
   the `DATABASE_URL` credentials. For an older installation missing `SMTP_MASTER_KEY`,
   add it once using 32 independently generated random bytes encoded as
   standard base64. Never replace an existing key during an upgrade. Keep
   the file at mode `0600` and compare privately with the backup.
4. From that same directory, run this Bash block. It updates only the hash
   for `server.env` and verifies every entry before replacing the manifest.

```bash
(
  set -eu
  umask 077
  next=$(mktemp .identities.XXXXXXXX)
  trap 'rm -f "$next"' EXIT
  sha256sum server.env > "$next"
  sed '/  server\.env$/d' identities.sha256 >> "$next"
  sha256sum --check --strict "$next"
  mv "$next" identities.sha256
)
```

After every check passes, rerun the installer from its original directory
and choose `start`. Confirm the dashboard shows the expected data.

## Test protocol 3 separately

Protocol 3 requires TLS at the Go server. Use the public HTTPS origin for
devices. The generated private CA is only for the proxy's connection to
the backend. Prefer a native install for this test. The Docker image has
no access to host signers, so you must provide and configure a signer
inside the container.

1. The wizard starts with no authorized apps. Add the app's trust root,
   release signer and delivery settings to `selection-v3.json`, keep it at
   mode `0600` and restart the server.
2. Create a protocol 3 release, upload its artifacts, submit the signed
   update authority for admission and activate the platform with all its
   architectures.
3. Install the release on the device, authorize its installation key and
   complete the enrollment challenge. Verify patch installation separately
   from the server health check.

See the [protocol 3 configuration and enrollment guide](https://github.com/tony-cloud/shorebird-server/blob/e0c89a04aa1770c963d11cc1f4502ef5153842fc/docs/SELECTION_V3.md).
The [P4 live driver](HARDENING_P4_IMPLEMENTATION.md#commands-and-live-exit-conditions)
runs on loopback only.
