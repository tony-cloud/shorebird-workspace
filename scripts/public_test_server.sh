#!/usr/bin/env bash
# Generated installers carry the Linux binaries and dashboard after the final exit.
set +vx
set -euo pipefail
umask 077
export LC_ALL=C
unset CDPATH TAR_OPTIONS GZIP db_url password jwt signing smtp_master_key secret

#@PAYLOAD_METADATA@

fail() { printf 'Shorebird setup failed. %s\n' "$*" >&2; exit 1; }
need() {
    local tool
    for tool in "$@"; do
        command -v "$tool" >/dev/null || fail "Install $tool and try again."
    done
}

ask() {
    printf '%s ' "$1" >&2
    IFS= read -r answer || fail 'Input ended before the wizard finished.'
    answer=${answer:-${2:-}}
}

retry_input() {
    [[ -t 0 ]] || fail "$1"
    printf '%s\n' "$1" >&2
}

choice() {
    local prompt=$1 i
    shift
    while :; do
        ask "$prompt (default 1)" 1
        for ((i=1; i<=$#; i++)); do
            if [[ $answer == "$i" || ${answer,,} == "${!i}" ]]; then
                answer=${!i}
                return
            fi
        done
        retry_input "Choose a number from 1 through $#."
    done
}

yes_no() {
    while :; do
        ask "$1 [y/N]" n
        case ${answer,,} in
            y|yes) answer=true; return ;;
            n|no) answer=false; return ;;
            *) retry_input 'Answer yes or no.' ;;
        esac
    done
}

confirm() {
    yes_no "$1"
    if [[ $answer == false ]]; then echo 'Cancelled.'; exit 0; fi
}

private_dir() {
    [[ -d $1 && ! -L $1 && -O $1 && $(stat -c %a "$1") == 700 ]] ||
        fail "Expected a private directory (0700) at $1."
}

private_file() {
    [[ -f $1 && ! -L $1 && -O $1 && $(stat -c '%a:%h' "$1") == 600:1 ]] ||
        fail "Expected a private file (0600, one link) at $1. Restore the original state."
}

valid_port() {
    [[ $port =~ ^[1-9][0-9]{3,4}$ && $port -ge 1024 && $port -le 65535 ]]
}

valid_address() {
    if [[ $ingress == http ]]; then
        [[ $base_url == "http://127.0.0.1:$port" ]] || return 1
        host=127.0.0.1
        authority=127.0.0.1:$port
        return
    fi
    local label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
    [[ $base_url =~ ^https://($label\.)+$label(:[1-9][0-9]{0,4})?$ ]] || return 1
    authority=${base_url#https://}
    host=${authority%%:*}
    [[ ${#host} -le 247 && ! ${host##*.} =~ ^[0-9]+$ ]] || return 1
    public_port=443
    if [[ $authority == *:* ]]; then
        public_port=${authority##*:}
        [[ $public_port -le 65535 && $public_port != 443 && $public_port != "$port" ]]
    fi
}

valid_storage() {
    [[ $storage =~ ^[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,119}$ && $storage != shorebird.db* ]]
}

valid_email() {
    local address=$1 part=${1%@*} atom='[a-zA-Z0-9_+-]+'
    local label='[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?'
    [[ ${#address} -le 254 && ${#part} -le 64 && $address =~ ^$atom(\.$atom)*@$label(\.$label)+$ ]]
}

ask_default_email() {
    while :; do
        ask "Default administrator email for an empty database (type an address or press Enter for $1)" "$1"
        valid_email "$answer" && return
        retry_input 'Enter a valid administrator email, for example admin@example.org.'
    done
}

postgres_name() {
    while :; do
        ask "PostgreSQL $1 [$2]" "$2"
        [[ $answer =~ ^[a-zA-Z_][a-zA-Z0-9_-]{0,62}$ ]] && return
        retry_input "Use a PostgreSQL $1 of up to 63 letters, digits, underscores or hyphens, starting with a letter or underscore."
    done
}

configure_socket() {
    local dir pg_port role db result encoded
    need psql env id
    while :; do
        ask 'PostgreSQL socket directory [/var/run/postgresql]' /var/run/postgresql
        dir=$answer
        # Both libpq and pgx split a comma-separated host list after URL decoding.
        if [[ $dir != /* || ! -d $dir || $dir == *[[:cntrl:],]* ]]; then
            retry_input 'Use an existing absolute socket directory without commas or control characters.'
            continue
        fi
        while :; do
            ask 'PostgreSQL port [5432]' 5432
            pg_port=$answer
            [[ $pg_port =~ ^[1-9][0-9]{0,4}$ && $pg_port -le 65535 ]] && break
            retry_input 'Use a PostgreSQL port from 1 through 65535.'
        done
        [[ -S $dir/.s.PGSQL.$pg_port ]] && break
        retry_input 'No PostgreSQL socket at that directory and port. Check the server settings.'
    done
    postgres_name role "$(id -un)"
    role=$answer
    postgres_name database shorebird_test
    db=$answer
    # Check the session's write policy and ownership without running trial DDL.
    result=$(env -i PATH="$PATH" PGPASSFILE=/dev/null PGCONNECT_TIMEOUT=5 \
        psql -X -w -h "$dir" -p "$pg_port" -U "$role" -d "$db" -Atq -v ON_ERROR_STOP=1 -c "
        SELECT inet_server_addr() IS NULL AND current_user = session_user
           AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
           AND current_setting('transaction_read_only') = 'off'
           AND has_schema_privilege(n.oid, 'USAGE')
           AND has_schema_privilege(n.oid, 'CREATE')
           AND NOT EXISTS (
               SELECT FROM pg_catalog.pg_class c
               WHERE c.relnamespace = n.oid AND c.relkind IN ('r', 'p', 'S')
                 AND NOT pg_has_role(c.relowner, 'USAGE'))
        FROM pg_catalog.pg_roles r, pg_catalog.pg_namespace n
        WHERE r.rolname = current_user AND n.nspname = current_schema()" 2>/dev/null) || result=
    [[ $result == t ]] ||
        fail 'PostgreSQL socket check failed. Check passwordless access, role privileges and schema ownership for migrations.'
    encoded=$(printf '%s' "$dir" | jq -sRr @uri)
    db_url="postgres://$role@localhost:$pg_port/$db?host=$encoded&sslmode=disable"
}

configure() {
    printf 'Shorebird %s (%s) for Linux %s\n' "$SB_VERSION" "$SB_REVISION" "$arch"
    choice 'Runtime [1 systemd user service, 2 manual background, 3 Docker]' systemd manual docker
    runtime=$answer
    choice 'HTTPS [1 existing HAProxy, 2 separately managed Caddy, 3 local HTTP only]' haproxy caddy http
    ingress=$answer
    while :; do
        ask 'Backend port on 127.0.0.1 [18081]' 18081
        port=$answer
        valid_port && break
        retry_input 'Use a port from 1024 through 65535.'
    done
    while :; do
        if [[ $ingress == http ]]; then
            base_url=http://127.0.0.1:$port
        else
            ask 'Public base URL (for example https://patches.example.com)'
            base_url=$answer
        fi
        valid_address && break
        retry_input 'Use https:// and a lowercase DNS name. Omit :443, the backend port, paths, credentials and queries.'
    done
    if [[ $runtime == docker ]]; then
        choice 'Database [1 SQLite, 2 existing PostgreSQL]' sqlite postgres
    else
        choice 'Database [1 SQLite, 2 existing PostgreSQL, 3 PostgreSQL Unix socket]' sqlite postgres socket
    fi
    database=$answer
    if [[ $database == socket ]]; then
        configure_socket
    elif [[ $database == postgres ]]; then
        while :; do
            printf 'PostgreSQL URL (hidden, percent-encode reserved characters) ' >&2
            IFS= read -rs db_url || fail 'Missing PostgreSQL URL.'
            printf '\n' >&2
            [[ $db_url =~ ^postgres(ql)?://[^/]+/[^/?]+(\?.*)?$ &&
               $db_url != *[[:space:][:cntrl:]]* && $db_url != *\\* &&
               $db_url != *\"* && $db_url != *\'* ]] && break
            retry_input 'Enter a postgres://host/database URL. Percent-encode spaces, quotes and backslashes.'
        done
    fi
    while :; do
        ask 'Storage directory under data/ [storage]' storage
        storage=$answer
        valid_storage && break
        retry_input 'Use a single folder name under data, without spaces or slashes.'
    done
    local default_email=admin@$host
    if [[ $ingress == http ]]; then default_email=admin@localhost.test; fi
    default_email=${DEFAULT_ADMIN_EMAIL:-$default_email}
    valid_email "$default_email" || fail 'Correct or unset DEFAULT_ADMIN_EMAIL and try again.'
    ask_default_email "$default_email"
    email=$answer
    automatic=false
    local updates='external Docker image replacement'
    if [[ $runtime != docker ]]; then
        yes_no 'Enable automatic stable updates'
        automatic=$answer
        updates='manual signed ZIP uploads'
        if [[ $automatic == true ]]; then updates='daily stable releases and signed ZIP uploads'; fi
    fi
    printf '\nInstall in %s\nRuntime %s, %s, loopback port %s\nDashboard %s/dashboard\nAPI %s/api/v1\nDatabase %s, storage data/%s\nDefault administrator (empty database only) %s\nUpdates via %s\n' \
        "$state" "$runtime" "$ingress" "$port" "$base_url" "$base_url" "$database" "$storage" "$email" "$updates"
    echo 'Credentials will be saved privately. The server applies database migrations on startup.'
    if [[ $ingress == http ]]; then
        echo 'Use only on a trusted local machine. HTTP has no ingress filters, Protocol 3 or OIDC.'
    else
        echo 'The proxy must be configured separately. Dashboard and API will both be public.'
    fi
    confirm 'Install and start'
}

extract_bundle() {
    local target=$1 digest
    [[ -f $installer && -r $installer ]] || fail 'Save the installer to a file before running it.'
    sed '1,/^#@PAYLOAD@$/d' "$installer" | base64 -d > "$target/payload.tgz" ||
        fail 'Invalid payload. Download the installer again.'
    digest=$(sha256sum < "$target/payload.tgz")
    [[ ${digest%% *} == "$SB_SHA256" ]] || fail 'Embedded payload SHA-256 mismatch.'
    tar --no-same-owner --no-same-permissions -xzf "$target/payload.tgz" -C "$target" ||
        fail 'Invalid payload archive.'
    rm "$target/payload.tgz"
    [[ -s $target/bin/shorebird-server-linux-$arch && -s $target/web/index.html &&
       -s $target/web/css/style.css && -s $target/web/js/app.js &&
       -s $target/VERSION && $(<"$target/VERSION") == "$SB_VERSION" ]] ||
        fail 'Invalid payload contents.'
    mv "$target/bin/shorebird-server-linux-$arch" "$target/bin/shorebird-server"
    rm -f "$target/bin/shorebird-server-linux-"*
    mv "$target/VERSION" "$target/bin/"
    chmod 700 "$target/bin" "$target/bin/shorebird-server" "$target/web"
}

generate_tls() {
    local tls=$1/tls roots
    mkdir "$tls"
    for roots in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt \
                 /etc/ssl/ca-bundle.pem /etc/ssl/cert.pem; do
        [[ ! -s $roots ]] || break
    done
    [[ -s $roots ]] || fail 'Install the system CA certificates package.'
    openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 3650 \
        -subj '/CN=Shorebird private upstream CA' -addext basicConstraints=critical,CA:TRUE \
        -addext keyUsage=critical,keyCertSign -keyout "$tls/ca.key" -out "$tls/ca.crt" 2>/dev/null ||
        fail 'Could not create the private CA. Use OpenSSL 1.1.1 or newer.'
    openssl req -new -newkey rsa:2048 -nodes -subj '/CN=Shorebird upstream' \
        -keyout "$tls/server.key" -out "$tls/server.csr" 2>/dev/null ||
        fail 'Could not create the upstream key.'
    printf 'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n' "$host" > "$tls/server.ext"
    openssl x509 -req -in "$tls/server.csr" -CA "$tls/ca.crt" -CAkey "$tls/ca.key" \
        -set_serial 1 -days 1825 -sha256 -extfile "$tls/server.ext" -out "$tls/server.crt"
    rm "$tls/ca.key" "$tls/server.csr" "$tls/server.ext"
    openssl verify -CAfile "$tls/ca.crt" -verify_hostname "$host" "$tls/server.crt" >/dev/null
    cat "$roots" "$tls/ca.crt" > "$tls/roots.pem"
    jq -n --arg origin "$base_url" '{audience:$origin,apps:{}}' > "$1/selection-v3.json"
}

write_proxy() {
    local hosts=$authority
    if [[ $public_port == 443 ]]; then hosts="$host $host:443"; fi
    if [[ $ingress == haproxy ]]; then
        cat > "$1/haproxy.cfg" <<EOF
    # Add these rules before broader routes in the existing HTTPS frontend.
    acl shorebird_test_host hdr(host) -i $hosts
    http-request set-log-level silent if { ssl_fc } shorebird_test_host
    use_backend shorebird_test if { ssl_fc } shorebird_test_host

# Copy only tls/ca.crt to /etc/haproxy/shorebird-test-ca.crt.
# Add this backend at the top level. Keep the existing public certificate.
backend shorebird_test
    mode http
    http-request deny unless { ssl_fc_sni -i $host }
    acl shorebird_ambiguous path_reg -i (//|/[.][.]?(/|$)|%(2e|2f|5c|25|00))
    acl shorebird_private path,url_dec -m beg -i /auth/register /auth/verify-email /auth/sso /auth/password-reset /api/v1/server/update/local /api/v1/server/maintenance
    http-request deny if shorebird_ambiguous or shorebird_private
    http-request set-header Host $authority
    http-request set-header X-Forwarded-Host $authority
    http-request set-header X-Forwarded-Proto https
    # Keep one client address. Disable option forwardfor on this route.
    http-request set-header X-Forwarded-For %[src]
    http-request del-header Forwarded
    http-request del-header X-Real-IP
    option httpchk
    http-check send meth GET uri /health ver HTTP/1.1 hdr Host $authority
    http-check expect status 200
    server shorebird_local 127.0.0.1:$port ssl verify required ca-file /etc/haproxy/shorebird-test-ca.crt verifyhost $host sni str($host) check check-sni $host
EOF
    else
        cat > "$1/Caddyfile" <<EOF
# Copy only tls/ca.crt to /etc/caddy/shorebird-test-ca.crt.
{
    log default {
        output discard
    }
    servers {
        strict_sni_host
    }
}

$base_url {
    @ambiguous expression \`{http.request.orig_uri}.matches('(?i)^[^?]*(//|/[.][.]?(/|[?]|$)|%(2e|2f|5c|25|00))')\`
    @private path /auth/register* /auth/verify-email* /auth/sso* /auth/password-reset* /api/v1/server/update/local* /api/v1/server/maintenance*
    route {
        respond @ambiguous 403
        respond @private 403
        reverse_proxy https://127.0.0.1:$port {
            header_up Host $authority
            header_up X-Forwarded-Host $authority
            header_up X-Forwarded-Proto https
            header_up -Forwarded
            header_up -X-Real-IP
            transport http {
                tls_trust_pool file /etc/caddy/shorebird-test-ca.crt
                tls_server_name $host
            }
        }
    }
}
EOF
    fi
}

write_settings() {
    local dest=$1 password jwt signing smtp_master_key bind=127.0.0.1 home=$state
    local socket=false
    if [[ $database == socket ]]; then
        socket=true
        database=postgres
    fi
    project=shorebird-test-$(openssl rand -hex 10)
    password=$(openssl rand -hex 32)
    jwt=$(openssl rand -hex 48)
    signing=$(openssl rand -base64 32)
    smtp_master_key=$(openssl rand -base64 32)
    mkdir "$dest/data" "$dest/data/$storage"
    printf '%s' "$password" | jq -Rs --arg email "$email" '{email:$email,password:.}' > "$dest/bootstrap.json"
    if [[ $runtime == docker ]]; then
        bind=0.0.0.0
        home=/app
        cat > "$dest/Dockerfile" <<EOF
FROM scratch
WORKDIR /app
COPY --chown=$EUID:$(id -g) bin/shorebird-server /app/bin/shorebird-server
COPY --chown=$EUID:$(id -g) web /app/web
USER $EUID:$(id -g)
ENTRYPOINT ["/app/bin/shorebird-server"]
EOF
    else
        printf '{"channel":"stable","use_mirror":false,"auto_update":%s,"check_interval_seconds":86400}\n' \
            "$automatic" > "$dest/bin/server-update.json"
    fi
    if [[ $ingress != http ]]; then
        generate_tls "$dest"
        write_proxy "$dest"
    fi
    {
        printf 'SERVER_HOST=%s\nSERVER_PORT=%s\nSERVER_BASE_URL=%s\n' "$bind" "$port" "$base_url"
        if [[ $ingress == haproxy && ( $runtime == manual || $runtime == systemd ) ]]; then
            echo 'SERVER_TRUSTED_PROXY_IP=127.0.0.1'
        fi
        printf 'DB_DRIVER=%s\nDB_AUTO_MIGRATE=true\n' "$database"
        if [[ $database == sqlite ]]; then
            printf 'DB_PATH=%s/data/shorebird.db\n' "$home"
        else
            printf 'DATABASE_URL=%s\n' "$db_url"
            if [[ $socket == true ]]; then
                printf 'PGPASSFILE=/dev/null\nPGPASSWORD=\n'
            fi
        fi
        printf 'STORAGE_DRIVER=local\nSTORAGE_LOCAL_DIR=%s/data/%s\n' "$home" "$storage"
        printf 'DEFAULT_ADMIN_EMAIL=%s\nDEFAULT_ADMIN_PASSWORD=%s\n' "$email" "$password"
        printf 'JWT_SECRET=%s\nPATCH_SIGNING_MASTER_KEY=%s\n' "$jwt" "$signing"
        printf 'SMTP_MASTER_KEY=%s\n' "$smtp_master_key"
        if [[ $runtime == docker ]]; then
            echo 'SHOREBIRD_SERVER_MANAGED_EXTERNALLY=docker'
        else
            echo 'SERVER_SELF_UPDATE=on'
            echo 'SERVER_UPDATE_TRIAL_SECONDS=300'
        fi
        echo 'GITHUB_ACTIONS_OIDC_ENABLED=false'
        if [[ $ingress != http ]]; then
            printf 'SERVER_TLS_CERT_FILE=%s/tls/server.crt\nSERVER_TLS_KEY_FILE=%s/tls/server.key\n' "$home" "$home"
            printf 'SSL_CERT_FILE=%s/tls/roots.pem\nSHOREBIRD_SELECTION_V3_CONFIG=%s/selection-v3.json\n' "$home" "$home"
        fi
    } > "$dest/server.env"
    unset db_url
    (
        cd "$dest"
        sha256sum server.env bootstrap.json
        if [[ $ingress != http ]]; then
            sha256sum tls/ca.crt tls/roots.pem tls/server.crt tls/server.key
        fi
    ) > "$dest/identities.sha256"
    jq -n --arg runtime "$runtime" --arg ingress "$ingress" --argjson port "$port" \
        --arg base_url "$base_url" --arg database "$database" --arg storage "$storage" \
        --arg email "$email" --arg project "$project" --arg key_ids "$SB_KEY_IDS" --arg state "$state" \
        '{format:"shorebird-test-bash-v1",runtime:$runtime,ingress:$ingress,port:$port,
          base_url:$base_url,database:$database,storage:$storage,email:$email,project:$project,
          key_ids:$key_ids,state:$state}' > "$dest/deployment.json"
}

load_settings() {
    local config=$state/deployment.json
    [[ -f $config && ! -L $config ]] ||
        fail 'Unrecognized or legacy deployment. Leave it intact and choose a new --state-dir.'
    private_file "$config"
    jq -e --arg state "$state" '.format == "shorebird-test-bash-v1" and .state == $state
        and (.runtime == "manual" or .runtime == "systemd" or .runtime == "docker")
        and (.ingress == "haproxy" or .ingress == "caddy" or .ingress == "http")
        and (.database == "sqlite" or .database == "postgres")
        and (.project | test("^shorebird-test-[a-f0-9]{20}$"))
        and (.key_ids | type == "string" and length > 0)' "$config" >/dev/null ||
        fail 'Invalid, moved or legacy deployment. Restore it or use a new --state-dir.'
    runtime=$(jq -r .runtime "$config")
    ingress=$(jq -r .ingress "$config")
    port=$(jq -r .port "$config")
    base_url=$(jq -r .base_url "$config")
    database=$(jq -r .database "$config")
    storage=$(jq -r .storage "$config")
    project=$(jq -r .project "$config")
    key_ids=$(jq -r .key_ids "$config")
    if ! valid_port || ! valid_address || ! valid_storage; then
        fail 'Invalid saved address, port or storage directory.'
    fi
}

check_files() {
    local path
    for path in bin data "data/$storage" web; do private_dir "$state/$path"; done
    private_file "$state/bootstrap.json"
    private_file "$state/server.env"
    private_file "$state/identities.sha256"
    (cd "$state" && sha256sum --check --strict --status identities.sha256) ||
        fail 'Deployment identity checksum mismatch. Restore the original credentials or TLS files.'
    [[ -O $binary && -f $binary && ! -L $binary && -x $binary && -s $state/web/index.html ]] ||
        fail 'Restore the existing server binary and web files.'
    if [[ $runtime != docker ]]; then private_file "$state/bin/server-update.json"; fi
    if [[ $ingress != http ]]; then
        private_dir "$state/tls"
        for path in tls/ca.crt tls/roots.pem tls/server.key tls/server.crt selection-v3.json; do
            private_file "$state/$path"
        done
        jq -e --arg url "$base_url" '.audience == $url and (.apps | type == "object")' \
            "$state/selection-v3.json" >/dev/null || fail 'Check the Protocol 3 audience and apps.'
    fi
    if [[ $database == sqlite && ( -e $state/database.ready || -e $state/data/shorebird.db || -L $state/data/shorebird.db ) ]]; then
        path=$state/data/shorebird.db
        [[ -O $path && -f $path && ! -L $path && -s $path && $(stat -c %h "$path") == 1 ]] ||
            fail 'SQLite database missing or unsafe. Restore it before starting.'
    fi
}

docker_local() { docker --host unix:///var/run/docker.sock "$@"; }

runtime_requirements() {
    local version
    case $runtime in
        systemd)
            need systemctl
            [[ -x /usr/bin/sha256sum ]] || fail 'Install GNU coreutils for systemd startup checks.'
            systemctl --user show-environment >/dev/null 2>&1 ||
                fail 'No systemd user manager. Start a user session or choose manual background mode.'
            ;;
        manual) need nohup readlink env ;;
        docker)
            need docker id
            version=$(docker_local version --format '{{.Server.Version}}' 2>/dev/null) ||
                fail 'Check access to the local Docker socket.'
            [[ $version =~ ^[0-9]+\. && ${version%%.*} -ge 28 ]] ||
                fail 'Docker Engine 28 or newer is required for loopback port isolation.'
            ;;
    esac
}

check_port() {
    if (exec 8<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
        fail "Port $port is already in use. Leave the other service running and choose a free port."
    fi
}

systemd_unit() {
    cat <<EOF
[Unit]
Description=Shorebird test server

[Service]
Type=simple
WorkingDirectory=$state
EnvironmentFile=$state/server.env
ExecStartPre=/usr/bin/sha256sum --check --strict --status identities.sha256
ExecStart="$binary"
UMask=0077
KillMode=mixed
TimeoutStopSec=30
Restart=on-failure
RestartSec=5
NoNewPrivileges=true

[Install]
WantedBy=default.target
EOF
}

check_unit() {
    if [[ -e $unit_path || -L $unit_path ]]; then
        [[ -O $unit_path && -f $unit_path && ! -L $unit_path && $(<"$unit_path") == "$(systemd_unit)" ]] ||
            fail "Unexpected user unit. Check $unit_path."
    fi
}

start_systemd() {
    mkdir -p -- "${unit_path%/*}"
    if [[ ! -e $unit_path ]]; then
        (set -C; systemd_unit > "$unit_path")
    fi
    systemctl --user daemon-reload
    systemctl --user enable --now "$unit"
}

# The supervisor may still run the previous executable after an update.
process_stamp() {
    local record
    [[ -r /proc/$1/stat ]] || return 1
    IFS= read -r record < "/proc/$1/stat" || return 1
    local -a fields
    read -ra fields <<< "${record##*) }"
    [[ ${fields[0]} != Z ]] || return 1
    printf '%s' "${fields[19]}"
}

manual_running() {
    local image stamp
    [[ -e $state/server.pid || -L $state/server.pid ]] || return 1
    private_file "$state/server.pid"
    private_file "$state/server.started"
    pid=$(<"$state/server.pid")
    [[ $pid =~ ^[1-9][0-9]*$ ]] || fail 'Invalid supervisor PID.'
    stamp=$(process_stamp "$pid") || return 1
    image=$(readlink "/proc/$pid/exe") || return 1
    [[ -O /proc/$pid && $stamp == "$(<"$state/server.started")" &&
       $(readlink "/proc/$pid/cwd") == "$state" &&
       ( $image == "$binary" || $image == "$binary.previous-"* || $image == "$binary (deleted)" ) ]] ||
        fail 'The recorded PID belongs to another process. Check server.pid before continuing.'
}

start_manual() {
    local stamp
    if [[ -e $state/server.log || -L $state/server.log ]]; then private_file "$state/server.log"; fi
    # Export literal lines in a clean process. No shell expansion of values or secrets in argv.
    (
        cd "$state"
        exec 9<&-
        # shellcheck disable=SC2016  # The child loads the settings and expands $1.
        exec nohup env -i PATH="$PATH" HOME="$HOME" bash --noprofile --norc -c '
            umask 077
            while IFS= read -r setting; do export "$setting" || exit 1; done < server.env
            exec "$1"
        ' shorebird "$binary"
    ) </dev/null >> "$state/server.log" 2>&1 &
    pid=$!
    stamp=$(process_stamp "$pid") || fail "Startup failed. Check $state/server.log."
    rm -f "$state/server.started" "$state/server.pid"
    printf '%s\n' "$stamp" > "$state/server.started"
    printf '%s\n' "$pid" > "$state/server.pid"
}

docker_exists() {
    local owner
    owner=$(docker_local container inspect --format '{{index .Config.Labels "io.shorebird.test.state"}}' "$project" 2>/dev/null) ||
        return 1
    [[ $owner == "$state" ]] || fail 'An unrelated container already uses this name.'
}

start_docker() {
    local -a mounts=(--mount "type=bind,src=$state/data,dst=/app/data")
    if ! docker_exists; then
        private_file "$state/Dockerfile"
        if [[ $ingress != http ]]; then
            mounts+=(--mount "type=bind,src=$state/tls,dst=/app/tls,readonly"
                     --mount "type=bind,src=$state/selection-v3.json,dst=/app/selection-v3.json,readonly")
        fi
        # Only these three paths enter the immutable image. Credentials stay on the host.
        tar -C "$state" -cf - Dockerfile bin/shorebird-server web |
            docker_local build --network=none --label "io.shorebird.test.state=$state" --tag "$project:local" -
        docker_local create --name "$project" --label "io.shorebird.test.state=$state" \
            --user "$EUID:$(id -g)" --restart unless-stopped --read-only --tmpfs /tmp:mode=1777 \
            --cap-drop ALL --security-opt no-new-privileges:true --env-file "$state/server.env" \
            --publish "127.0.0.1:$port:$port" "${mounts[@]}" "$project:local" >/dev/null 2>&1 ||
            fail 'Docker could not create the container. Check the bind mounts and server.env.'
    fi
    docker_local start "$project"
}

running() {
    case $runtime in
        manual) manual_running ;;
        systemd) [[ -f $unit_path ]] && systemctl --user is-active --quiet "$unit" ;;
        docker) docker_exists && [[ $(docker_local inspect --format '{{.State.Running}}' "$project") == true ]] ;;
    esac
}

stop_server() {
    local deadline
    case $runtime in
        manual)
            if manual_running; then
                kill -TERM "$pid"
                deadline=$((SECONDS + 30))
                while manual_running; do
                    (( SECONDS < deadline )) || fail 'Shutdown timed out. Check the supervisor log.'
                    sleep 1
                done
            fi
            rm -f "$state/server.pid" "$state/server.started"
            ;;
        systemd)
            if [[ -f $unit_path ]]; then systemctl --user stop "$unit"; fi
            ;;
        docker)
            if docker_exists; then docker_local stop --time 30 "$project"; fi
            ;;
    esac
    printf 'Stopped. State retained in %s.\n' "$state"
}

backend_request() {
    local path=$1
    shift
    local -a options=(-q -s --noproxy '*' --connect-timeout 2 --max-time 5)
    if [[ $ingress != http ]]; then
        options+=(--cacert "$state/tls/ca.crt" --connect-to "$host:$public_port:127.0.0.1:$port")
    fi
    curl "${options[@]}" "$@" "$base_url$path"
}

# Each replacement core creates a new local secret. Never pass it on the command line.
updater_request() {
    local file=$state/bin/server-local-update.secret secret
    [[ -f $file && ! -L $file && -O $file && $(stat -c '%a:%h' "$file") == 600:1 ]] || return 1
    IFS= read -r secret < "$file" || return 1
    [[ $secret =~ ^[a-f0-9]{64}$ ]] || return 1
    printf 'Authorization: Bearer %s\n' "$secret" |
        backend_request /api/v1/server/update/local -H @- "$@"
}

verified_updater() {
    local status digest journal=$binary.update.json
    status=$(updater_request --fail | jq -ec '
        select(.mode == "active" and .install_writable == true and (.development_trust // false) == false
        and (.trusted_key_ids | type == "array" and length > 0 and all(test("^sha256:[a-f0-9]{64}$")))
        and (.current_version | type == "string" and length > 0))') || return 1
    if ! jq -e --arg keys "$key_ids" '(.trusted_key_ids | sort) == ($keys | split(",") | sort)' <<< "$status" >/dev/null; then
        # A signed successor can rotate pins. Check the image against the updater's transaction.
        [[ -f $journal && ! -L $journal && -O $journal && $(stat -c '%a:%h' "$journal") == 600:1 ]] || return 1
        digest=$(sha256sum < "$binary") || return 1
        jq -e --arg hash "${digest%% *}" --argjson status "$status" '
            .state == $status.journal_state and
            (if .state == "trial" or .state == "healthy" then
                .new_version == $status.current_version and .new_hash == $hash
             elif .state == "rolled_back" then
                .old_version == $status.current_version and .old_hash == $hash
             else false end)' "$journal" >/dev/null || return 1
    fi
    printf '%s\n' "$status"
}

probe_backend() {
    backend_request /health --fail | jq -e --arg db "$database" '
        .status == "ok" and .backend.database == $db and .backend.storage == "Local filesystem"' >/dev/null || return 1
    backend_request /dashboard --fail | cmp -s - "$state/web/index.html" || return 1
    backend_request /web/css/style.css --fail | cmp -s - "$state/web/css/style.css" || return 1
    backend_request /api/v1/schemas/selection-v3.json --fail | jq -e 'type == "object"' >/dev/null || return 1
}

verify_email_snapshot() {
    local address=$1 env_path=$2 manifest=$3 metadata=$4 name
    local -a unchanged=(bootstrap.json)
    if [[ $ingress != http ]]; then
        private_dir "$state/tls"
        unchanged+=(tls/ca.crt tls/roots.pem tls/server.crt tls/server.key)
    fi
    for name in "$env_path" "${unchanged[@]}"; do private_file "$state/$name"; done
    private_file "$manifest"
    private_file "$metadata"
    # Compare every expected entry, including files outside the rollback directory.
    (cd "$state" && sha256sum "$env_path" "${unchanged[@]}") |
        sed '1s|  .*|  server.env|' | cmp -s - "$manifest" ||
        fail 'The identity manifest is incomplete or does not match the saved files. Restore the matching state.'
    if ! valid_email "$address" ||
       [[ $(sed -n '/^DEFAULT_ADMIN_EMAIL=/p' "$state/$env_path") != "DEFAULT_ADMIN_EMAIL=$address" ]] ||
       ! jq -se --arg old "$address" 'length == 1 and .[0].email == $old' "$metadata" >/dev/null; then
        fail 'The saved default email does not match server.env. Restore the matching deployment files.'
    fi
}

verify_default_email() {
    check_files
    verify_email_snapshot "$1" server.env "$state/identities.sha256" "$state/deployment.json"
}

# A signal or a failed rename can leave a mixture of old and new files. Keep
# the originals until the final checksum passes, and resume rollback on rerun.
recover_default_email() (
    local pending=$state/.admin-email.pending name old
    local env_path=server.env manifest=$state/identities.sha256 metadata=$state/deployment.json
    if [[ ! -e $pending && ! -L $pending ]]; then return; fi
    private_dir "$pending"
    shopt -s dotglob nullglob
    local -a files=("$pending"/*)
    # Only a prefix of the ordered renames below may have completed.
    (( ${#files[@]} <= 3 )) || fail 'Unexpected files in the pending email change.'
    if (( ${#files[@]} >= 1 )); then metadata=$pending/deployment.json; fi
    if (( ${#files[@]} >= 2 )); then manifest=$pending/identities.sha256; fi
    if (( ${#files[@]} == 3 )); then env_path=.admin-email.pending/server.env; fi
    private_file "$metadata"
    jq -es 'length == 2 and (.[0] | del(.email)) == (.[1] | del(.email))' \
        "$metadata" "$state/deployment.json" >/dev/null ||
        fail 'The pending email change belongs to another deployment. Restore the matching state.'
    old=$(jq -er '.email | select(type == "string")' "$metadata") ||
        fail 'Missing email in the pending deployment metadata.'
    verify_email_snapshot "$old" "$env_path" "$manifest" "$metadata"
    for name in server.env identities.sha256 deployment.json; do
        if [[ -e $pending/$name ]]; then mv -fT -- "$pending/$name" "$state/$name"; fi
    done
    rmdir -- "$pending"
    echo 'Restored the previous default email after an interrupted change.'
)

save_default_email() (
    local stage pending=$state/.admin-email.pending digest name
    stage=$(mktemp -d "$state/.admin-email.XXXXXXXX")
    trap 'recover_default_email; rm -rf -- "$stage"' EXIT
    trap 'exit 1' HUP INT TERM
    mkdir "$stage/old"
    cp -- "$state"/{server.env,deployment.json,identities.sha256} "$stage/old/"
    sed "s/^DEFAULT_ADMIN_EMAIL=.*/DEFAULT_ADMIN_EMAIL=$2/" "$stage/old/server.env" > "$stage/server.env"
    jq --arg email "$2" '.email = $email' "$stage/old/deployment.json" > "$stage/deployment.json"
    digest=$(sha256sum < "$stage/server.env")
    sed "s/^[0-9a-f]\{64\}  server\.env$/${digest%% *}  server.env/" \
        "$stage/old/identities.sha256" > "$stage/identities.sha256"
    verify_default_email "$1"
    for name in server.env deployment.json identities.sha256; do
        cmp -s "$stage/old/$name" "$state/$name" || fail 'Deployment settings changed. Rerun the wizard.'
    done
    mv -T -- "$stage/old" "$pending"
    for name in deployment.json server.env identities.sha256; do
        mv -fT -- "$stage/$name" "$state/$name"
    done
    verify_default_email "$2"
    mv -T -- "$pending" "$stage/old"
)

change_default_email() {
    local old next
    need sed mktemp cp
    echo 'This default is used only when the database has no users. Existing accounts and passwords stay unchanged.'
    printf 'To change your sign-in email, open %s/account and choose Change email. Sign in with any enrolled second factor, then verify your password and the code sent to the new address.\n' "$base_url"
    old=$(jq -er '.email | select(type == "string")' "$state/deployment.json") ||
        fail 'Missing default administrator email in deployment.json.'
    valid_email "$old" || fail 'Invalid saved default administrator email.'
    verify_default_email "$old"
    ask_default_email "$old"
    next=$answer
    if [[ $next == "$old" ]]; then echo 'Default administrator email unchanged.'; return; fi
    if [[ $runtime == docker ]]; then
        echo 'Docker keeps its existing environment until you recreate the container. This wizard will leave it running.'
    else
        echo 'The running service keeps its existing environment until the next full service restart.'
    fi
    confirm "Change the default administrator email from $old to $next"
    if ! running || ! probe_backend; then
        fail 'Start this deployment and check its health before changing the default email.'
    fi
    backend_request /auth/public-settings --fail | jq -se 'length == 1 and .[0].bootstrap_empty_only == true' >/dev/null ||
        fail 'Upgrade the server first. It must create an administrator only when the database has no users.'
    if [[ $runtime != docker ]]; then
        verified_updater | jq -e '.journal_state != "trial"' >/dev/null ||
            fail 'Check the native updater and wait for any update trial to finish before changing the default email.'
    fi
    save_default_email "$old" "$next"
    echo 'Saved the default administrator email. Initial credentials in bootstrap.json are unchanged.'
}

wait_ready() {
    local deadline=$((SECONDS + $1)) started=${2:-false} status hint
    while :; do
        if probe_backend && running; then
            if [[ $runtime == docker ]]; then
                echo 'Docker is ready. Replace the image to update this server.'
                break
            elif status=$(verified_updater); then
                jq -r '"Server \(.current_version) ready. Signed self-update active, channel \(.channel), automatic updates \(.auto_update)."' <<< "$status"
                break
            fi
        fi
        if (( SECONDS >= deadline )); then
            case $runtime in
                manual) hint=$state/server.log ;;
                systemd) hint="journalctl --user -u $unit" ;;
                docker) hint="docker logs $project" ;;
            esac
            if [[ $started == true ]]; then
                stop_server
                if [[ $runtime == systemd && $action == install ]]; then
                    systemctl --user disable "$unit"
                fi
            fi
            fail "Backend or updater readiness failed. Check $hint and rerun with this state."
        fi
        sleep 1
    done
    if [[ $database == sqlite && ! -e $state/database.ready ]]; then
        (set -C; printf 'initialized\n' > "$state/database.ready")
    fi
    printf 'Dashboard %s/dashboard\nAPI %s/api/v1\n' "$base_url" "$base_url"
}

install_update() {
    local zip response code target status deadline
    [[ $runtime != docker ]] || fail 'Docker manages this installation. Replace the image to update it.'
    if ! running || ! verified_updater >/dev/null; then
        fail 'Start the native server and check its signing keys first.'
    fi
    ask 'Signed ZIP path'
    zip=$answer
    [[ -f $zip && -r $zip && -s $zip ]] || fail 'Choose a readable signed ZIP file.'
    echo 'Back up your database first. Rollback restores the executable only. A local upload can install a signed prerelease.'
    confirm 'Install signed update'
    response=$(updater_request --max-time 900 -H 'Content-Type: application/zip' --data-binary "@$zip" -w '\n%{http_code}') ||
        fail 'Upload interrupted. Check status before retrying.'
    code=${response##*$'\n'}
    response=${response%$'\n'*}
    if [[ $code != 202 ]]; then
        reason=$(jq -r '.code | select(type == "string" and test("^[A-Za-z0-9_]+$"))' <<< "$response" 2>/dev/null || :)
        fail "Update rejected (HTTP $code, ${reason:-unknown error})."
    fi
    target=$(jq -er '.available_version | select(type == "string" and length > 0)' <<< "$response") ||
        fail 'Update accepted but version unknown. Check status before retrying.'
    printf 'Update %s accepted. Waiting for restart and a healthy trial.\n' "$target"
    deadline=$((SECONDS + 540))
    while (( SECONDS < deadline )); do
        sleep 2
        status=$(verified_updater) || continue
        if jq -e --arg target "$target" '.state == "error" or (.journal_state == "rolled_back" and .rolled_back_version == $target)' <<< "$status" >/dev/null; then
            fail 'Update failed or was rolled back. Check the server update audit log.'
        fi
        if jq -e --arg target "$target" '.current_version == $target and .journal_state == "healthy"' <<< "$status" >/dev/null &&
           running && probe_backend; then
            printf 'Signed update %s is healthy.\n' "$target"
            return
        fi
    done
    fail 'Update did not reach healthy status. Check status and the journal before retrying.'
}

start_server() {
    local started=false
    check_files
    if ! running; then
        check_port
        case $runtime in
            manual) start_manual ;;
            systemd) start_systemd ;;
            docker) start_docker ;;
        esac
        started=true
    fi
    wait_ready 60 "$started"
    if [[ $ingress != http ]]; then
        if [[ $ingress == haproxy ]]; then
            echo "Copy only $state/tls/ca.crt to /etc/haproxy/shorebird-test-ca.crt."
            echo "Merge $state/haproxy.cfg into your existing HTTPS configuration. Keep your public certificate automation."
        else
            echo "Copy only $state/tls/ca.crt to /etc/caddy/shorebird-test-ca.crt."
            echo "Install Caddy separately and use $state/Caddyfile for automatic public HTTPS."
        fi
        echo "Only the loopback backend was checked. Verify $base_url/health through the public proxy."
        echo "Configure Protocol 3 trust for your apps in $state/selection-v3.json."
    fi
    if [[ $runtime == systemd ]]; then
        echo "User service $unit is enabled. Check user lingering for startup before login."
    fi
    echo "The original installation credentials are in $state/bootstrap.json. Change the password at first login."
}

lock_state() {
    private_dir "$state"
    exec 9< "$state"
    flock -n 9 || fail 'Another wizard is managing this installation.'
}

has_state() (
    shopt -s nullglob dotglob
    local files=("$state"/*)
    (( ${#files[@]} > 0 ))
)

main() {
    state=${HOME:?}/.local/share/shorebird-test
    case ${1:-} in
        --help|-h)
            echo 'Usage: bash deploy-shorebird-test.sh [--state-dir /absolute/path]'
            echo 'Run as a non-root Linux user. Rerun for status, start, stop, a signed ZIP update or a default administrator email change.'
            return ;;
        --state-dir) [[ $# == 2 ]] || fail 'Specify one absolute state directory.'; state=$2 ;;
        '') [[ $# == 0 ]] || fail 'See --help.' ;;
        *) fail 'See --help.' ;;
    esac
    [[ $EUID != 0 && $(uname -s) == Linux && ${BASH_VERSINFO[0]} -ge 4 ]] ||
        fail 'Run as a non-root Linux user with Bash 4 or newer.'
    [[ -n ${SB_SHA256:-} && -n ${SB_KEY_IDS:-} ]] || fail 'Use a generated installer with an embedded payload.'
    case $(uname -m) in
        x86_64|amd64) arch=amd64 ;;
        aarch64|arm64) arch=arm64 ;;
        *) fail 'This installer supports Linux amd64 and arm64.' ;;
    esac
    need jq curl cmp flock realpath stat sha256sum
    [[ $state =~ ^/[a-zA-Z0-9_./\ -]+$ && $state == "$(realpath -m "$state")" && $state != */ && $state != *" " ]] ||
        fail 'Use an absolute directory without symlinks, .. or special characters.'
    installer=$(realpath "${BASH_SOURCE[0]}")
    binary=$state/bin/shorebird-server
    action=install
    local locked=false
    if [[ -d $state ]]; then
        lock_state
        locked=true
        if has_state; then
            load_settings
            recover_default_email
            printf 'Existing %s deployment in %s\n' "$runtime" "$state"
            choice 'Action [1 status, 2 start, 3 stop, 4 update, 5 change default administrator email]' status start stop update email
            action=$answer
        fi
    fi
    if [[ $action == install ]]; then
        need openssl tar base64 sed mktemp
        configure
        runtime_requirements
        check_port
        if [[ $locked == false ]]; then
            mkdir -p -- "${state%/*}/"
            mkdir -- "$state" || fail 'Could not create the state directory. Rerun to inspect it.'
            lock_state
        fi
        has_state && fail 'The state directory changed. Rerun to inspect it.'
        staging=$(mktemp -d "$state/.install.XXXXXXXX")
        trap 'rm -rf -- "$staging"' EXIT
        extract_bundle "$staging"
        write_settings "$staging"
        mv "$staging"/* "$state/"
        rmdir "$staging"
        trap - EXIT
        load_settings
    else
        runtime_requirements
    fi
    if [[ $runtime == systemd ]]; then
        unit=$project.service
        unit_path=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/$unit
        check_unit
    fi
    case $action in
        status)
            if running; then wait_ready 3; else echo 'Server is stopped.'; fi ;;
        install|start) start_server ;;
        stop) stop_server ;;
        update) install_update ;;
        email) change_default_email ;;
    esac
}

main "$@"
exit 0
