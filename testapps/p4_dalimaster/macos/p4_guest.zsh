#!/bin/zsh -f
# Control a private guest copy under an already authenticated disposable login.
set -eu
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export LC_ALL=C

bundle=org.tonycloud.dalimaster.dalimaster
app_name=dalimaster.app
uid=$(id -u)
login=$(id -un)
console_uid=$(stat -f '%u' /dev/console)
account_home=$(dscl . -read "/Users/$login" NFSHomeDirectory | sed -n 's/^NFSHomeDirectory: //p')
model=$(sysctl -n hw.model)
[[ "$(uname -m)" == arm64 && "$model" =~ '^VirtualMac[0-9]+,[0-9]+$' ]]
[[ "$uid" -ge 501 && "$uid" == "$console_uid" && "$account_home" == "$HOME" ]]
[[ "$HOME" == "$(cd "$HOME" && pwd -P)" ]]
home_disk=$(df -P "$HOME" | awk 'NR == 2 {print $1}')
[[ "$home_disk" =~ '^/dev/disk[0-9]+s[0-9]+([s][0-9]+)?$' ]]
launchctl print "gui/$uid" >/dev/null 2>&1
container="$HOME/Library/Containers/$bundle"

operation="$1"
case "$operation" in
  preflight)
    [[ ! -e "$container" && ! -L "$container" ]]
    printf '%s\t%s\t%s\n' "$uid" "$(sw_vers -productVersion)" "$model"
    exit
    ;;
  create)
    [[ ! -e "$container" && ! -L "$container" ]]
    run_id="$2"
    [[ "$run_id" =~ '^[a-f0-9]{32}$' ]]
    state_dir=$(mktemp -d /private/tmp/p4-dalimaster-guest.XXXXXXXX)
    printf '%s' "$run_id" >"$state_dir/run"
    printf '%s\n' "$state_dir"
    exit
    ;;
esac

state_dir="$2"
run_id="$3"
[[ "$state_dir" =~ '^/private/tmp/p4-dalimaster-guest\.[A-Za-z0-9]{8}$' ]]
[[ "$run_id" =~ '^[a-f0-9]{32}$' ]]
[[ -d "$state_dir" && ! -L "$state_dir" && "$(stat -f '%u:%Lp' "$state_dir")" == "$uid:700" ]]
[[ -f "$state_dir/run" && ! -L "$state_dir/run" && "$(cat "$state_dir/run")" == "$run_id" ]]

verify_container() {
  local group="$1" app_id="$2" marker_dir
  [[ "$group" =~ '^[A-Z0-9]{10}\.org\.tonycloud\.dalimaster\.dalimaster$' ]] || return 1
  [[ "$app_id" =~ '^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$' ]] || return 1
  marker_dir="$container/Data/Library/Application Support"
  [[ -d "$container" && ! -L "$container" && "$(stat -f '%u' "$container")" == "$uid" ]] || return 1
  [[ "$marker_dir" == "$(cd "$marker_dir" && pwd -P)" ]] || return 1
  local marker="$marker_dir/open-shorebird-p4-dalimaster-owner"
  [[ -f "$marker" && ! -L "$marker" && "$(stat -f '%u' "$marker")" == "$uid" ]] || return 1
  cmp -s "$marker" <(printf '%s\n%s\n%s\n%s\n' "$run_id" "$uid" "$group" "$app_id")
}

app_process() {
  local image="$1" nonce="$2"
  ps -axww -o pid=,uid=,command= | awk -v owner="$uid" -v image="$image" \
    -v unique=" --p4-dalimaster $run_id $nonce " '
      $2 == owner && $3 == image && index($0, unique) > 0 {print $1}
    '
}

verify_app() {
  local app="$1" requirement="$2" host_sha="$3" libusb_sha="$4" yaml_sha="$5"
  [[ "$host_sha" =~ '^[a-f0-9]{64}$' && "$libusb_sha" =~ '^[a-f0-9]{64}$' &&
     "$yaml_sha" =~ '^[a-f0-9]{64}$' ]]
  codesign --verify --deep --strict --test-requirement "$requirement" "$app"
  [[ "$(shasum -a 256 "$app/Contents/MacOS/dalimaster" | cut -d ' ' -f 1)" == "$host_sha" ]]
  [[ "$(shasum -a 256 "$app/Contents/Frameworks/libusb-1.0.0.dylib" | cut -d ' ' -f 1)" == "$libusb_sha" ]]
  [[ "$(shasum -a 256 "$app/Contents/Frameworks/App.framework/Resources/flutter_assets/shorebird.yaml" |
       cut -d ' ' -f 1)" == "$yaml_sha" ]]
}

loopback_listener() {
  local snapshot
  snapshot=$(netstat -an -p tcp) || return 1
  awk -v port="$1" '
    $6 == "LISTEN" && $4 ~ ("\\." port "$") { print $4 }
  ' <<< "$snapshot"
}

case "$operation" in
  check-listener|check-online)
    port="$4"
    [[ "$port" =~ '^[0-9]{2,5}$' ]]
    listeners=$(loopback_listener "$port") || exit 1
    [[ "$listeners" == "127.0.0.1.$port" ]]
    if [[ "$operation" == check-listener ]]; then
      printf 'loopback\n'
    else
      curl --silent --show-error --fail --max-time 5 --noproxy '*' \
        --cacert "$state_dir/update-ca.pem" "https://127.0.0.1:$port/health"
    fi
    ;;
  check-offline)
    port="$4"
    [[ "$port" =~ '^[0-9]{2,5}$' ]]
    listeners=$(loopback_listener "$port") || exit 1
    [[ -z "$listeners" ]]
    if nc -G 2 -z 127.0.0.1 "$port"; then
      exit 1
    fi
    printf 'closed\n'
    ;;
  install)
    slot="$4"
    expected="$5"
    profile="$6"
    requirement="$7"
    [[ "$slot" == original || "$slot" == tampered ]]
    [[ "$expected" =~ '^[a-f0-9]{64}$' && "$profile" =~ '^[a-f0-9]{64}$' ]]
    archive="$state_dir/$slot.zip"
    [[ -f "$archive" && ! -L "$archive" ]]
    [[ "$(shasum -a 256 "$archive" | cut -d ' ' -f 1)" == "$expected" ]]
    mkdir "$state_dir/$slot"
    ditto -x -k "$archive" "$state_dir/$slot"
    app="$state_dir/$slot/$app_name"
    verify_app "$app" "$requirement" "$8" "$9" "${10}"
    [[ "$(shasum -a 256 "$app/Contents/embedded.provisionprofile" | cut -d ' ' -f 1)" == "$profile" ]]
    rm "$archive"
    ;;
  owner)
    if verify_container "$4" "$5"; then
      stat -f '%d:%i' "$container"
    fi
    ;;
  start|process|stop)
    slot="$4"
    nonce="$5"
    [[ "$slot" == original || "$slot" == tampered ]]
    [[ "$nonce" =~ '^[a-f0-9]{32}$' ]]
    app="$state_dir/$slot/$app_name"
    image="$app/Contents/MacOS/dalimaster"
    log="$state_dir/launch-$nonce.log"
    errors="$state_dir/launch-$nonce.stderr"
    [[ -f "$image" && ! -L "$image" ]]
    case "$operation" in
      start)
        group="$6"
        app_id="$7"
        action="$8"
        [[ "$action" == probe || "$action" == update || "$action" == enroll ||
           "$action" == refused-update || "$action" == cleanup ]]
        if [[ -e "$container" || -L "$container" ]]; then
          verify_container "$group" "$app_id"
        fi
        verify_app "$app" "$9" "${10}" "${11}" "${12}"
        [[ ! -e "$log" && ! -L "$log" && ! -e "$errors" && ! -L "$errors" ]]
        touch "$log" "$errors"
        open -n -a "$app" --stdout "$log" --stderr "$errors" \
          --args --p4-dalimaster "$run_id" "$nonce" "$action" "$app_id"
        ;;
      process)
        app_process "$image" "$nonce"
        ;;
      stop)
        process_id=$(app_process "$image" "$nonce")
        if [[ -n "$process_id" ]]; then
          [[ "$process_id" =~ '^[0-9]+$' ]]
          kill -TERM "$process_id"
          for _ in {1..20}; do
            [[ -n "$(app_process "$image" "$nonce")" ]] || break
            sleep 0.25
          done
          remaining=$(app_process "$image" "$nonce")
          if [[ -n "$remaining" ]]; then
            [[ "$remaining" == "$process_id" ]]
            kill -KILL "$process_id"
          fi
        fi
        [[ ! -L "$log" && ! -L "$errors" ]]
        rm -f "$log" "$errors"
        ;;
    esac
    ;;
  observe)
    nonce="$4"
    [[ "$nonce" =~ '^[a-f0-9]{32}$' ]]
    log="$state_dir/launch-$nonce.log"
    errors="$state_dir/launch-$nonce.stderr"
    [[ -f "$log" && ! -L "$log" && -f "$errors" && ! -L "$errors" ]]
    head -c 4194305 "$log"
    printf '\n'
    head -c 4194305 "$errors"
    ;;
  remove-container)
    verify_container "$4" "$5"
    [[ "$(stat -f '%d:%i' "$container")" == "$6" ]]
    rm -rf -- "$container"
    [[ ! -e "$container" && ! -L "$container" ]]
    ;;
  has-container)
    if [[ -e "$container" || -L "$container" ]]; then
      printf 'present\n'
    fi
    ;;
  remove-scratch)
    rm -rf -- "$state_dir"
    [[ ! -e "$state_dir" ]]
    ;;
  *)
    exit 64
    ;;
esac
