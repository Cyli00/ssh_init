#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
bash -n linux_ssh_init.sh
# Sourcing does not run main; validate functions without touching host SSH.
# shellcheck source=../linux_ssh_init.sh
source ./linux_ssh_init.sh

die() { echo "FAIL: $*" >&2; exit 1; }
expect_accept() { "$@" || die "unexpected rejection: $*"; }
expect_reject() { if "$@"; then die "unexpected acceptance: $*"; fi; }

for p in 1 22 10022 65535; do expect_accept is_valid_port "$p"; done
for p in 0 00022 08 65536 -1 22x '' 999999999999; do
    expect_reject is_valid_port "$p"
done

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
ssh-keygen -q -t ed25519 -N '' -f "$tmp/testkey"
key="$(cat "$tmp/testkey.pub")"
expect_accept validate_pubkey "$key"
expect_reject validate_pubkey "ssh-ed25519 fakekey"
expect_reject validate_pubkey "ssh-ed25519"
expect_reject validate_pubkey "command=evil $key"
expect_reject validate_pubkey "$key"$'\n'"PermitRootLogin yes"

# Test effective settings using a fake sshd -T, without needing root.
cat > "$tmp/sshd" <<'MOCK'
#!/usr/bin/env bash
printf '%s\n' "${EFFECTIVE_CONFIG}"
MOCK
chmod +x "$tmp/sshd"
SSHD_BIN="$tmp/sshd"
TARGET_USER=testuser
SSH_PORT=10022
PERMIT_ROOT=no
export EFFECTIVE_CONFIG=$'port 10022\npasswordauthentication no\nkbdinteractiveauthentication no\npubkeyauthentication yes\npermitrootlogin no'
expect_accept verify_sshd_effective
EFFECTIVE_CONFIG+=$'\nport 22'
expect_reject verify_sshd_effective
EFFECTIVE_CONFIG=$'port 10022\npasswordauthentication yes\nkbdinteractiveauthentication no\npubkeyauthentication yes\npermitrootlogin no'
expect_reject verify_sshd_effective

# OpenSSH 10.5 prints mixed-case keywords.
EFFECTIVE_CONFIG=$'Port 10022\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nPermitRootLogin no'
expect_accept verify_sshd_effective
EFFECTIVE_CONFIG+=$'\nPort 22'
expect_reject verify_sshd_effective

# Accept OpenSSH's legacy spelling only for key-only root login.
PERMIT_ROOT=prohibit-password
EFFECTIVE_CONFIG=$'port 10022\npasswordauthentication no\nkbdinteractiveauthentication no\npubkeyauthentication yes\npermitrootlogin without-password'
expect_accept verify_sshd_effective
EFFECTIVE_CONFIG="${EFFECTIVE_CONFIG/without-password/prohibit-password}"
expect_accept verify_sshd_effective
for policy in yes no forced-commands-only; do
    EFFECTIVE_CONFIG="${EFFECTIVE_CONFIG%permitrootlogin *}permitrootlogin $policy"
    expect_reject verify_sshd_effective
done
EFFECTIVE_CONFIG="${EFFECTIVE_CONFIG%permitrootlogin *}permitrootlogin without-password"
PERMIT_ROOT=no
expect_reject verify_sshd_effective
PERMIT_ROOT=prohibit-password
EFFECTIVE_CONFIG+=$'\npermitrootlogin yes'
expect_reject verify_sshd_effective

# Non-root target must not hide an unsafe Match User root.
cat > "$tmp/sshd" <<'MOCK'
#!/usr/bin/env bash
printf '%s\n' 'port 10022' 'passwordauthentication no' 'kbdinteractiveauthentication no' 'pubkeyauthentication yes'
if [[ "$*" == *user=root,* ]]; then
    printf '%s\n' 'permitrootlogin yes'
else
    printf '%s\n' 'permitrootlogin no'
fi
MOCK
PERMIT_ROOT=no
TARGET_USER=testuser
expect_reject verify_sshd_effective

# Public key parsing tolerates blank lines, CRLF and surrounding whitespace.
expect_reject validate_pubkey "$key"$'\033'
expect_reject validate_pubkey "$key"$'\n'"$key"
parsed=$(printf '\n  %s \r\n\n' "$key" | read_pubkey 2>/dev/null)
[[ "$parsed" == "$key" ]] || die 'CRLF/blank line parsing changed the public key'
PUBKEY="$key"
expect_reject confirm_apply < /dev/null
expect_reject confirm_apply <<< $'\n\n'
expect_reject confirm_apply <<< $'\n\nn'
expect_reject confirm_apply <<< $'\ny'
expect_accept confirm_apply <<< $'\n\nAPPLY'

# Exercise the main interactive workflow with all mutating actions mocked.
# A deliberately invalid or missing confirmation must stop before preflight.
(
    require_root() { :; }
    detect_distro() { DISTRO=debian; SSH_SERVICE=ssh; }
    get_distro_name() { echo "Mock Debian"; }
    default_target_user() { echo root; }
    detect_current_port() { echo 22; }
    preflight_ssh() { echo preflight >> "$tmp/actions"; }
    create_user_if_missing() { echo "user $1" >> "$tmp/actions"; }
    ensure_sudo_installed() { echo sudo >> "$tmp/actions"; }
    ensure_user_in_sudo_group() { :; }
    configure_passwordless_sudo() { echo "nopasswd $1" >> "$tmp/actions"; }
    install_pubkey() { [[ "$2" == "$key" ]] || return 1; echo "key $1" >> "$tmp/actions"; }
    write_sshd_config() { echo "config $1 $2" >> "$tmp/actions"; }
    sshd_check() { :; }
    open_ufw_if_present() { :; }
    restart_sshd() { echo restart >> "$tmp/actions"; }

    : > "$tmp/actions"
    if main <<< "$(printf '\n\n1\n\n\n\n%s\r\n\n\nn' "$key")" >/dev/null 2>&1; then
        die "blank paste/cancellation unexpectedly ran main"
    fi
    [[ ! -s "$tmp/actions" ]] || die "mutating call before explicit confirmation"

    main <<< "$(printf '\n\n1\n\n\n\n%s\r\n\nAPPLY' "$key")" >/dev/null 2>&1
    grep -Fxq 'config 10022 prohibit-password' "$tmp/actions" || die "root workflow failed"
    grep -Fxq 'restart' "$tmp/actions" || die "root workflow failed to restart"
    : > "$tmp/actions"
    main --mirror tuna <<< "$(printf '10022\ntestuser\n2\n2\n%s\r\n\nAPPLY\ny' "$key")" >/dev/null 2>&1
    grep -Fxq 'config 10022 no' "$tmp/actions" || die "non-root workflow failed"
    grep -Fxq "nopasswd testuser" "$tmp/actions" || die "non-root sudo workflow failed"
)

# Socket activation: exercise the switch and rollback with a stateful fake
# systemctl, so no real unit is touched.
(
    systemctl() {
        local action="$1" now=0 unit="" arg
        shift
        for arg in "$@"; do
            case "$arg" in
                --now) now=1 ;;
                -*) ;;
                *) unit="${arg%.service}" ;;
            esac
        done
        case "$action" in
            reset-failed) return ;;
            show) printf '%s\n' "0.0.0.0:${SOCKET_PORT:-22} (Stream)" "[::]:${SOCKET_PORT:-22} (Stream)"; return ;;
            is-active) [[ -e "$state/$unit.active" ]]; return ;;
            is-enabled) [[ -e "$state/$unit.enabled" ]]; return ;;
        esac
        echo "$action $unit" >> "$state/log"
        [[ "${FAIL_ON:-}" != "$action $unit" ]] || return 1
        case "$action" in
            enable) : > "$state/$unit.enabled" ;;
            disable)
                rm -f "${state:?}/${unit:?}.enabled"
                if (( now )); then rm -f "${state:?}/${unit:?}.active"; fi ;;
            stop) rm -f "${state:?}/${unit:?}.active" ;;
            start|restart)
                # systemd refuses to start a socket whose service is running.
                [[ "$unit" != ssh.socket || ! -e "$state/ssh.active" ]] || return 1
                : > "$state/$unit.active" ;;
        esac
    }
    reset_units() {
        state="$(mktemp -d "$tmp/units.XXXXXX")"
        : > "$state/log"
        for unit in "$@"; do : > "$state/$unit"; done
        SOCKET_ACTIVATION=0 SOCKET_WAS_ACTIVE=0 SOCKET_WAS_ENABLED=0
        SERVICE_WAS_ENABLED=0 SOCKET_CHANGED=0
        CONFIG_CHANGED=0 CONFIG_HAD_PREVIOUS=0 CONFIG_TEMP="" CONFIG_BACKUP=""
        CONFIG_FILE="$tmp/99-harden-ssh.conf"
        FAIL_ON=""
    }
    units() { (cd "$state" && find . -name '*.active' -o -name '*.enabled' | LC_ALL=C sort | tr '\n' ' '); }
    apply() (
        preflight_ssh
        trap 'rollback_on_exit "$?"' EXIT
        : > "$CONFIG_FILE"
        CONFIG_CHANGED=1
        [[ -z "${FAIL_CHECK:-}" ]] || exit 1
        restart_sshd
        CONFIG_CHANGED=0
    )
    mkdir -p "$tmp/bin"
    # Like the real sshd, fail the check when the runtime directory is missing.
    SSHD_RUN_DIR="$tmp/run-sshd"
    printf '#!/bin/sh\n[ -d "%s" ]\n' "$SSHD_RUN_DIR" > "$tmp/bin/sshd"
    chmod +x "$tmp/bin/sshd"
    PATH="$tmp/bin:$PATH"
    SSH_SERVICE=ssh
    SSH_PORT=10022

    reset_units ssh.active ssh.socket.active ssh.socket.enabled
    [[ "$(confirm_apply <<< APPLY 2>&1)" == *'ssh.socket will be disabled'* ]] || die "socket switch not disclosed"
    apply >/dev/null 2>&1 || die "socket switch failed"
    [[ "$(units)" == './ssh.active ./ssh.enabled ' ]] || die "after switch: $(units)"
    [[ "$(head -n1 "$state/log")" == 'enable ssh' ]] || die "socket disabled before the service was enabled"

    # Every failure must restore the exact original units and configuration.
    for failure in 'enable ssh' 'disable ssh.socket' 'restart ssh'; do
        reset_units ssh.socket.active ssh.socket.enabled
        FAIL_ON="$failure"
        if apply >/dev/null 2>&1; then die "ignored failure: $failure"; fi
        [[ "$(units)" == './ssh.socket.active ./ssh.socket.enabled ' ]] || die "rollback after '$failure': $(units)"
        [[ ! -e "$CONFIG_FILE" ]] || die "config left behind after '$failure'"
    done

    # If the socket cannot come back, SSH must stay reachable via the service.
    reset_units ssh.socket.active ssh.socket.enabled
    SOCKET_CHANGED=1 SOCKET_WAS_ACTIVE=1 SOCKET_WAS_ENABLED=1
    FAIL_ON='start ssh.socket'
    : > "$state/ssh.enabled"
    restore_ssh_socket >/dev/null 2>&1 || die "service fallback failed"
    [[ -e "$state/ssh.active" && -e "$state/ssh.enabled" ]] || die "no SSH listener after failed socket restore"

    # A failure before the switch, port 22, and hosts without the socket must
    # leave the units alone.
    reset_units ssh.socket.active ssh.socket.enabled
    if FAIL_CHECK=1 apply >/dev/null 2>&1; then die "ignored config failure"; fi
    [[ ! -s "$state/log" ]] || die "units touched before the configuration was validated"
    reset_units ssh.active ssh.enabled
    apply >/dev/null 2>&1 || die "plain service restart failed"
    [[ "$(cat "$state/log")" == 'restart ssh' ]] || die "unexpected unit changes without a socket"
    reset_units ssh.active ssh.socket.active ssh.socket.enabled
    SSH_PORT=22
    apply >/dev/null 2>&1 || die "port 22 failed"
    [[ "$(cat "$state/log")" == 'restart ssh' ]] || die "socket switched for port 22"

    # Keeping a custom port that the socket already uses needs no switch, and
    # moving such a socket back to 22 does.
    reset_units ssh.active ssh.socket.active ssh.socket.enabled
    SSH_PORT=2222 SOCKET_PORT=2222
    apply >/dev/null 2>&1 || die "reusing the socket port failed"
    [[ "$(cat "$state/log")" == 'restart ssh' ]] || die "socket switched for its own port"
    [[ "$(SSH_CONNECTION='' detect_current_port)" == 2222 ]] || die "socket port not detected"
    reset_units ssh.active ssh.socket.active ssh.socket.enabled
    SSH_PORT=22
    apply >/dev/null 2>&1 || die "moving the socket back to 22 failed"
    [[ "$(units)" == './ssh.active ./ssh.enabled ' ]] || die "socket kept its old port"
)

# Port reuse, drop-in precedence and rollback, with a fake sshd -T that reads
# the drop-in directory the way sshd does.
(
    SSHD_DROPIN_DIR="$tmp/dropins"
    mkdir -p "$SSHD_DROPIN_DIR"
    cat > "$tmp/sshd" <<'MOCK'
#!/usr/bin/env bash
cat "$DROPINS"/*.conf | awk '
    /^#/ || !NF { next }
    { k=tolower($1) }
    k == "port" { print "port " $2; ports=1; next }
    !(k in seen) { seen[k]=1; $1=k; print }
    END { if (!ports) print "port 22" }'
MOCK
    export DROPINS="$SSHD_DROPIN_DIR"
    SSHD_BIN="$tmp/sshd" DISTRO=test TARGET_USER=root PERMIT_ROOT=prohibit-password
    systemctl() { return 1; }
    ours="$SSHD_DROPIN_DIR/00-harden-ssh.conf"
    legacy="$SSHD_DROPIN_DIR/99-harden-ssh.conf"
    provider="$SSHD_DROPIN_DIR/50-cloud-init.conf"

    # A port that is already configured can be reused, and cloud-init cannot
    # turn password logins back on.
    printf '%s\n' 'Port 2222' 'PasswordAuthentication yes' > "$provider"
    SSH_PORT=2222
    write_sshd_config 2222 prohibit-password >/dev/null
    expect_accept verify_sshd_effective
    if grep -q '^Port' "$ours"; then die "duplicate Port directive"; fi

    # A second, different port is still refused.
    SSH_PORT=10022
    write_sshd_config 10022 prohibit-password >/dev/null
    grep -Fxq 'Port 10022' "$ours" || die "new port not written"
    expect_reject verify_sshd_effective
    rm -f "$provider"
    expect_accept verify_sshd_effective

    # Rerunning replaces the file from older versions; a failure restores both.
    rm -f "$ours" "$CONFIG_BACKUP"
    CONFIG_HAD_PREVIOUS=0 CONFIG_BACKUP=""
    printf '%s\n' '# Managed by linux_ssh_init.sh' 'Port 10022' > "$legacy"
    cp "$legacy" "$tmp/legacy"
    if ( trap 'rollback_on_exit "$?"' EXIT
         write_sshd_config 10022 prohibit-password
         [[ ! -e "$legacy" ]] || exit 0
         verify_sshd_effective || exit 0
         exit 1 ) >/dev/null 2>&1; then die "legacy file not migrated"; fi
    cmp "$legacy" "$tmp/legacy" || die "legacy file not restored"
    [[ "$(ls -A "$SSHD_DROPIN_DIR")" == 99-harden-ssh.conf ]] || die "rollback left files behind"

    EFFECTIVE_BASE=$'port 10022\npasswordauthentication no\nkbdinteractiveauthentication no\npubkeyauthentication yes\npermitrootlogin prohibit-password'
    effective_sshd_config() { printf '%s\n' "$EFFECTIVE_BASE" "$EXTRA"; }
    EXTRA=$'listenaddress [::]:10022\nlistenaddress 0.0.0.0:10022'
    expect_accept verify_sshd_effective
    EXTRA='listenaddress 0.0.0.0:2222'
    expect_reject verify_sshd_effective
    EXTRA='authorizedkeysfile /etc/ssh/keys/%u'
    expect_reject verify_sshd_effective
)

# Port prompt: the current port is always accepted, other busy ports are not.
(
    port_used_by_other() { [[ "$1" == 8080 || "$1" == 2222 ]]; }
    [[ "$(read_port 2222 2222 <<< '' 2>/dev/null)" == 2222 ]] || die "current port refused"
    [[ "$(read_port 10022 22 <<< $'8080\n22' 2>/dev/null)" == 22 ]] || die "busy port accepted"
    [[ "$(SSH_CONNECTION='192.0.2.1 5000 192.0.2.2 2200' detect_current_port)" == 2200 ]] || die "session port not detected"
)

# Brute-force settings: blank input selects the defaults.
[[ "$(read_ban_policy <<< $'\n\n\n' 2>/dev/null)" == '5 10' ]] || die "blocking defaults"
[[ "$(read_ban_policy <<< $'1\n99\n3\n60' 2>/dev/null)" == '3 60' ]] || die "custom blocking values"
[[ "$(read_ban_policy <<< 2 2>/dev/null)" == '0 0' ]] || die "blocking off"
BAN_ATTEMPTS=5 BAN_MINUTES=10
[[ "$(sshd_penalties 'persourcepenalties crash:90 authfail:5')" == 'authfail:134s min:600s max:3600s' ]] || die "penalties"
[[ "$(sshd_penalties 'persourcepenalties authfail:5 invaliduser:5')" == 'authfail:134s invaliduser:134s min:600s max:3600s' ]] || die "invaliduser penalty"
(
    systemctl() { [[ "$*" != *fail2ban* ]]; }
    sshguard() { :; }
    sleep() { :; }
    SSH_PORT=10022
    printf '%s\n' 'BACKEND="/x"' 'THRESHOLD=30' > "$tmp/sshguard.conf"
    setup_sshguard "$tmp/sshguard.conf" >/dev/null || die "sshguard setup"
    BAN_MINUTES=20
    setup_sshguard "$tmp/sshguard.conf" >/dev/null || die "sshguard rerun"
    # shellcheck source=/dev/null
    ( source "$tmp/sshguard.conf"
      journalctl() {
          printf '%s\n' 'Connection closed by authenticating user root 192.0.2.1 port 40 [preauth]' \
              'Invalid user bob from 192.0.2.2 port 41' \
              'Connection closed by invalid user bob 192.0.2.2 port 41 [preauth]' \
              'Received disconnect from 192.0.2.3 port 42:11: Bye Bye [preauth]' \
              'Disconnected from authenticating user root 2001:db8::3 port 42 [preauth]'
      }
      diff <(eval "$LOGREADER") - <<'LINES' || die "sshguard log filter"
Failed password for root from 192.0.2.1 port 40 ssh2
Invalid user bob from 192.0.2.2 port 41
Failed password for root from 2001:db8::3 port 42 ssh2
LINES
    )
    # shellcheck source=/dev/null
    ( source "$tmp/sshguard.conf"; [[ "$BACKEND $THRESHOLD $BLOCK_TIME" == '/x 50 1200' ]] ) || die "sshguard values"
    [[ "$(grep -c '^THRESHOLD' "$tmp/sshguard.conf")" -eq 2 ]] || die "sshguard block duplicated"
)

# Appending to a file without a final newline must keep both keys intact.
(
    mkdir -p "$tmp/home/.ssh"
    getent() { echo "u:x:1:1::$tmp/home:/bin/sh"; }
    chown() { :; }
    printf 'ssh-ed25519 OLDKEY' > "$tmp/home/.ssh/authorized_keys"
    install_pubkey "$(id -un)" "$key" >/dev/null
    [[ "$(cat "$tmp/home/.ssh/authorized_keys")" == "ssh-ed25519 OLDKEY"$'\n'"$key" ]] || die "authorized_keys corrupted"
)

# UFW must be recognized regardless of the system language.
(
    ufw() {
        if [[ "$1" == allow ]]; then echo "$2" >> "$tmp/ufw"; return; fi
        if [[ "${LC_ALL:-}" == C ]]; then echo "Status: active"; else echo "状态： 激活"; fi
    }
    LC_ALL=C.UTF-8 open_ufw_if_present 10022 >/dev/null 2>&1
    [[ "$(cat "$tmp/ufw")" == 10022/tcp ]] || die "UFW rule not added"
)

# Verify both APT source formats, folded URIs, security sources and custom URLs.
mirror=https://mirrors.tuna.tsinghua.edu.cn
cat > "$tmp/legacy.list" <<'SOURCES'
deb http://deb.debian.org/debian bookworm main
deb [arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] http://cn.archive.ubuntu.com/ubuntu/ jammy-updates main
deb http://ports.ubuntu.com/ubuntu-ports/ jammy main
deb http://ports.ubuntu.com/ubuntu-ports/ jammy-security main
deb http://security.debian.org/debian-security bookworm-security main
deb http://deb.debian.org/debian-security buster/updates main
deb https://private.example.org/debian bookworm main
# deb http://deb.debian.org/debian bookworm main
SOURCES
rewrite_apt_sources "$tmp/legacy.list" "$mirror" > "$tmp/rewritten.list"
grep -Fxq "deb $mirror/debian bookworm main" "$tmp/rewritten.list" || die "Debian mirror"
grep -Fxq "deb [arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] $mirror/ubuntu jammy-updates main" "$tmp/rewritten.list" || die "Ubuntu mirror or Signed-By lost"
grep -Fxq "deb $mirror/ubuntu-ports jammy main" "$tmp/rewritten.list" || die "Ubuntu ports mirror"
for unchanged in 'jammy-security' 'bookworm-security' 'buster/updates' 'private.example.org' '^#'; do
    diff <(grep "$unchanged" "$tmp/legacy.list") <(grep "$unchanged" "$tmp/rewritten.list") || die "modified protected source $unchanged"
done
cat > "$tmp/ubuntu.sources" <<'SOURCES'
Types: deb
URIs:http://archive.ubuntu.com/ubuntu/
 http://cn.archive.ubuntu.com/ubuntu/
Suites: noble noble-updates
Components: main
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: http://ports.ubuntu.com/ubuntu-ports
Suites: noble
 noble-security
Components: main
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: http://deb.debian.org/debian
Suites:bookworm-security
Components: main
SOURCES
rewrite_apt_sources "$tmp/ubuntu.sources" "$mirror" > "$tmp/rewritten.sources"
grep -Fxq "URIs: $mirror/ubuntu" "$tmp/rewritten.sources" || die "deb822 URI"
grep -Fxq " $mirror/ubuntu" "$tmp/rewritten.sources" || die "deb822 URI continuation"
grep -Fxq "URIs: http://ports.ubuntu.com/ubuntu-ports" "$tmp/rewritten.sources" || die "folded security stanza changed"
grep -Fxq "URIs: http://deb.debian.org/debian" "$tmp/rewritten.sources" || die "security stanza with no space changed"
diff <(grep '^Signed-By' "$tmp/ubuntu.sources") <(grep '^Signed-By' "$tmp/rewritten.sources") || die "deb822 Signed-By changed"

# The installation passes identical temporary options to both apt commands,
# never rewrites the source files, and cleans up even on failure.
mkdir -p "$tmp/etc-apt/sources.list.d"
cp "$tmp/legacy.list" "$tmp/etc-apt/sources.list"
cp "$tmp/ubuntu.sources" "$tmp/etc-apt/sources.list.d/ubuntu.sources"
(
    apt_log="$tmp/apt-invocations"
    apt-get() {
        local arg sources="" action=""
        for arg in "$@"; do
            case "$arg" in
                Dir::Etc::sourcelist=*) sources="${arg#*=}" ;;
                update|install) action="$arg" ;;
            esac
        done
        [[ -n "$sources" && -f "$sources" ]] || return 1
        grep -q 'https://mirrors.ustc.edu.cn/debian ' "$sources" || return 1
        printf '%s %s\n' "$action" "${sources%/*}" >> "$apt_log"
        [[ "$action" != update || "${FAIL_UPDATE:-0}" == 0 ]]
    }
    expect_accept install_with_mirror ustc "$tmp/etc-apt" sudo
    [[ "$(wc -l < "$tmp/apt-invocations")" -eq 2 ]] || die "APT update/install mismatch"
    [[ "$(cut -d' ' -f2 "$tmp/apt-invocations" | sort -u | wc -l)" -eq 1 ]] || die "APT used different source snapshots"
    [[ ! -e "$(tail -n1 "$tmp/apt-invocations" | cut -d' ' -f2)" ]] || die "temporary APT files not cleaned"
    : > "$tmp/apt-invocations"
    FAIL_UPDATE=1
    expect_reject install_with_mirror ustc "$tmp/etc-apt" sudo
    [[ "$(wc -l < "$tmp/apt-invocations")" -eq 1 ]] || die "APT install proceeded after update failure"
    [[ ! -e "$(tail -n1 "$tmp/apt-invocations" | cut -d' ' -f2)" ]] || die "failed temporary APT files not cleaned"
)
cmp "$tmp/legacy.list" "$tmp/etc-apt/sources.list" || die "modified original .list"
cmp "$tmp/ubuntu.sources" "$tmp/etc-apt/sources.list.d/ubuntu.sources" || die "modified original .sources"
expect_reject parse_args --mirror invalid
expect_reject parse_args --mirror
expect_accept parse_args --mirror=ustc
[[ "$APT_MIRROR" == ustc ]] || die "mirror argument not set"

echo "All non-destructive hardening checks passed."
