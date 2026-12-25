#!/usr/bin/env bash
set -euo pipefail

# ══════════════════════════════════════════════════════════════════════════════
# Colors and Formatting
# ══════════════════════════════════════════════════════════════════════════════
readonly RED='\033[0;31m'
readonly GREEN='\033[0;32m'
readonly YELLOW='\033[0;33m'
readonly BLUE='\033[0;34m'
readonly CYAN='\033[0;36m'
readonly BOLD='\033[1m'
readonly NC='\033[0m' # No Color

# Box drawing characters
readonly LINE_H="═"
readonly LINE_L="─"
readonly ARROW="→"
readonly CHECK="✔"
readonly CROSS="✖"
readonly WARN="⚠"

# ══════════════════════════════════════════════════════════════════════════════
# Global Variables
# ══════════════════════════════════════════════════════════════════════════════
DISTRO=""
SSH_SERVICE=""
TOTAL_STEPS=6
CURRENT_STEP=0
SSHD_BIN=""
CONFIG_FILE=""
CONFIG_BACKUP=""
CONFIG_TEMP=""
CONFIG_HAD_PREVIOUS=0
CONFIG_CHANGED=0
LEGACY_FILE=""
LEGACY_BACKUP=""
SSHD_RUN_DIR="/run/sshd"
SSHD_DROPIN_DIR="/etc/ssh/sshd_config.d"
BAN_ATTEMPTS=0
BAN_MINUTES=0
BAN_BACKEND=""
SSHD_PENALTIES=""
SOCKET_ACTIVATION=0
SOCKET_WAS_ACTIVE=0
SOCKET_WAS_ENABLED=0
SERVICE_WAS_ENABLED=0
SOCKET_CHANGED=0
APT_MIRROR="default"

# ══════════════════════════════════════════════════════════════════════════════
# UI Functions
# ══════════════════════════════════════════════════════════════════════════════
print_header() {
    local title="$1"
    local width=50
    local line=""
    for ((i=0; i<width; i++)); do line+="$LINE_H"; done

    echo ""
    echo -e "${CYAN}${line}${NC}"
    printf "${CYAN}   %s${NC}\n" "$title"
    echo -e "${CYAN}${line}${NC}"
    echo ""
}

print_separator() {
    local width=50
    local line=""
    for ((i=0; i<width; i++)); do line+="$LINE_L"; done
    echo -e "${CYAN}${line}${NC}"
}

print_step() {
    local step_num="$1"
    local step_title="$2"
    echo ""
    echo -e "${BOLD}${BLUE}[${step_num}/${TOTAL_STEPS}] ${step_title}${NC}"
}

print_action() {
    echo -e "${ARROW} $*"
}

print_ok() {
    echo -e "${GREEN}${CHECK} $*${NC}"
}

print_err() {
    echo -e "${RED}${CROSS} $*${NC}" >&2
}

print_warn() {
    echo -e "${YELLOW}${WARN} $*${NC}" >&2
}

print_info() {
    echo -e "${CYAN}${ARROW} $*${NC}"
}

print_footer_success() {
    echo ""
    print_separator
    echo -e "${GREEN}${CHECK} SSH hardening completed successfully${NC}"
    echo ""
    echo -e "Test in a ${BOLD}NEW${NC} terminal:"
    echo -e "  ${CYAN}ssh -p ${SSH_PORT} ${TARGET_USER}@<SERVER_IP>${NC}"
    echo ""
    print_warn "Do NOT close this session until confirmed."
    if [[ -n "${CLOUD_WARNING:-}" ]]; then
        print_warn "If using cloud provider, also allow TCP ${SSH_PORT} in security group."
    fi
    print_separator
    echo ""
}

# ══════════════════════════════════════════════════════════════════════════════
# System Detection
# ══════════════════════════════════════════════════════════════════════════════
detect_distro() {
    if [[ -f /etc/os-release ]]; then
        # shellcheck source=/dev/null
        source /etc/os-release
        case "${ID:-}" in
            debian)
                DISTRO="debian"
                SSH_SERVICE="ssh"
                ;;
            ubuntu)
                DISTRO="ubuntu"
                SSH_SERVICE="ssh"
                ;;
            *)
                # Try to detect Debian-based systems
                if [[ "${ID_LIKE:-}" == *"debian"* ]] || [[ "${ID_LIKE:-}" == *"ubuntu"* ]]; then
                    DISTRO="${ID}"
                    SSH_SERVICE="ssh"
                else
                    print_err "Unsupported distribution: ${ID:-unknown}"
                    print_info "This script supports Debian and Ubuntu based systems."
                    exit 1
                fi
                ;;
        esac
    else
        print_err "Cannot detect distribution (missing /etc/os-release)"
        exit 1
    fi
}

get_distro_name() {
    if [[ -f /etc/os-release ]]; then
        # shellcheck source=/dev/null
        source /etc/os-release
        echo "${PRETTY_NAME:-${ID:-Unknown}}"
    else
        echo "Unknown"
    fi
}

# ══════════════════════════════════════════════════════════════════════════════
# Validation Functions
# ══════════════════════════════════════════════════════════════════════════════
require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        print_err "This script must be run as root"
        print_info "Usage: sudo bash $0"
        exit 1
    fi
}

is_valid_port() {
    local p="$1"
    # Reject leading zeros and signs rather than letting Bash parse octal.
    [[ "$p" =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$p <= 65535 ))
}

is_valid_username() {
    local u="$1"
    # Username: start with letter, contain only letters, numbers, underscore, hyphen
    [[ "$u" =~ ^[a-z_][a-z0-9_-]*$ ]] || return 1
    return 0
}

validate_pubkey() {
    local key="$1"
    local tmp

    # Only accept a single, unadorned authorized_keys public key, not options,
    # arbitrary text, or multiline input. ssh-keygen verifies the key blob.
    [[ "$key" != *$'\r'* && "$key" != *$'\n'* ]] || return 1
    # Tabs are allowed as field separators, but reject other control characters
    # (including terminal escape sequences in an untrusted key comment).
    [[ "${key//$'\t'/}" != *[[:cntrl:]]* ]] || return 1
    [[ "$key" =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)[[:space:]]+([A-Za-z0-9+/]+={0,2})([[:space:]].*)?$ ]] || return 1

    tmp="$(mktemp)" || return 1
    chmod 600 "$tmp"
    printf '%s\n' "$key" > "$tmp"
    if ssh-keygen -l -f "$tmp" >/dev/null 2>&1; then
        rm -f -- "$tmp"
        return 0
    fi
    rm -f -- "$tmp"
    return 1
}

# ══════════════════════════════════════════════════════════════════════════════
# User Functions
# ══════════════════════════════════════════════════════════════════════════════
default_target_user() {
    if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
        echo "${SUDO_USER}"
    else
        echo "root"
    fi
}

user_exists() {
    id "$1" >/dev/null 2>&1
}

# Only replace known public distribution archive URLs. Keep security
# repositories, custom/cloud/private repositories and Signed-By options intact.
# APT still validates repository signatures with the normal system keyrings.
rewrite_apt_sources() {
    local file="$1" mirror="$2" format=list
    [[ "$file" == *.sources ]] && format=deb822
    awk -v mirror="$mirror" -v format="$format" '
        function is_security(s) {
            sub(/^[Ss][Uu][Ii][Tt][Ee][Ss]:[[:space:]]*/, "", s)
            sub(/[[:space:]]*#.*/, "", s)
            return s ~ /(^|[[:space:]])[^[:space:]]+(-security|\/updates)([[:space:]]|$)/
        }
        function rewrite(line,    n, a, i, result, changed, prefix) {
            # Accept URIs: with or without a space after the colon.
            if (match(line, /^[Uu][Rr][Ii][Ss]:/)) {
                prefix=substr(line, 1, RLENGTH)
                line=substr(line, RLENGTH+1)
            }
            n = split(line, a, /[[:space:]]+/)
            for (i=1; i<=n; i++) {
                if (a[i] ~ /^https?:\/\/(deb|ftp(\.[a-z0-9-]+)?)\.debian\.org\/debian\/?$/) {
                    a[i] = mirror "/debian"; changed=1
                } else if (a[i] ~ /^https?:\/\/([a-z0-9-]+\.)?archive\.ubuntu\.com\/ubuntu\/?$/) {
                    a[i] = mirror "/ubuntu"; changed=1
                } else if (a[i] ~ /^https?:\/\/ports\.ubuntu\.com\/ubuntu-ports\/?$/) {
                    a[i] = mirror "/ubuntu-ports"; changed=1
                }
                result = (i == 1 ? a[i] : result " " a[i])
            }
            return changed ? prefix (prefix != "" && result !~ /^[[:space:]]/ ? " " : "") result : prefix line
        }
        BEGIN { if (format == "deb822") { RS=""; FS="\n"; ORS="\n\n" } }
        format == "list" {
            if ($0 ~ /^[[:space:]]*deb(-src)?[[:space:]]/ && !is_security($0)) {
                line=$0
                comment=""
                if (match(line, /[[:space:]]+#/)) {
                    comment=substr(line, RSTART)
                    line=substr(line, 1, RSTART-1)
                }
                print rewrite(line) comment
            } else print
            next
        }
        {
            # A DEB822 stanza can combine suites. Do not remap any of it if
            # one suite is a security suite (including a folded Suites field).
            in_suites=0; security=0
            for (i=1; i<=NF; i++) {
                if ($i ~ /^[Ss][Uu][Ii][Tt][Ee][Ss]:/) in_suites=1
                else if ($i !~ /^[[:space:]]/) in_suites=0
                if (in_suites && is_security($i)) security=1
            }
            if (security) { print; next }
            in_uris=0
            for (i=1; i<=NF; i++) {
                if ($i ~ /^[Uu][Rr][Ii][Ss]:/) in_uris=1
                else if ($i !~ /^[[:space:]]/) in_uris=0
                if (in_uris) $i=rewrite($i)
            }
            # Reconstruct the stanza with newlines, not awk default OFS.
            result=$1
            for (i=2; i<=NF; i++) result=result "\n" $i
            print result
        }
    ' "$file"
}

# Runs in a subshell so cleanup cannot overwrite the main SSH rollback trap.
install_with_mirror() (
    local mirror="$1" apt_dir="$2" tmp file target original_umask
    shift 2
    case "$mirror" in
        tuna) mirror="https://mirrors.tuna.tsinghua.edu.cn" ;;
        ustc) mirror="https://mirrors.ustc.edu.cn" ;;
        *) print_err "Unknown APT mirror: $mirror"; return 1 ;;
    esac
    tmp="$(mktemp -d)" || return 1
    trap 'rm -rf -- "$tmp"' EXIT
    chmod 755 "$tmp"
    mkdir -p "$tmp/sources.list.d" "$tmp/lists" || return 1
    chmod 700 "$tmp/sources.list.d"
    # Sources can include credentials; do not expose copies to other users.
    original_umask="$(umask)"
    umask 077
    # Preserve system source configuration; use temporary source files and
    # metadata for both update and install. Include deb822 and legacy lists.
    : > "$tmp/sources.list"
    local changed=0
    for file in "$apt_dir/sources.list" "$apt_dir/sources.list.d/"*.list "$apt_dir/sources.list.d/"*.sources; do
        [[ -f "$file" ]] || continue
        if [[ "$file" == "$apt_dir/sources.list" ]]; then
            target="$tmp/sources.list"
        else
            target="$tmp/sources.list.d/${file##*/}"
        fi
        rewrite_apt_sources "$file" "$mirror" > "$target" || return 1
        if ! cmp -s "$file" "$target"; then changed=1; fi
    done
    umask "$original_umask"
    if (( changed == 0 )); then
        print_warn "No standard archive URL was replaced; using configured sources."
    fi
    print_info "Temporary APT mirror: $mirror (security sources kept)"
    local -a apt_opts=(
        -o "Dir::Etc::sourcelist=$tmp/sources.list"
        -o "Dir::Etc::sourceparts=$tmp/sources.list.d"
        -o "Dir::State::lists=$tmp/lists"
    )
    apt-get "${apt_opts[@]}" -o APT::Update::Error-Mode=any update -qq || return 1
    apt-get "${apt_opts[@]}" install -y -qq "$@" || return 1
)

apt_install() {
    export DEBIAN_FRONTEND=noninteractive
    if [[ "$APT_MIRROR" == "default" ]]; then
        apt-get update -qq || return 1
        apt-get install -y -qq "$@" || return 1
    elif ! install_with_mirror "$APT_MIRROR" /etc/apt "$@"; then
        print_err "Mirror installation failed; check connectivity or rerun without --mirror."
        return 1
    fi
}

ensure_sudo_installed() {
    if command -v sudo >/dev/null 2>&1; then
        return 0
    fi
    print_action "Installing sudo..."
    apt_install sudo || return 1
    print_ok "sudo installed"
}

create_user_if_missing() {
    local u="$1"
    if user_exists "$u"; then
        print_info "User: ${u} (existing)"
        return 0
    fi
    print_action "Creating user: ${u}"
    if ! adduser --disabled-password --gecos "" "$u" >/dev/null; then
        print_err "Could not create user: ${u}"
        return 1
    fi
    print_ok "User created: ${u}"
}

ensure_user_in_sudo_group() {
    local u="$1"
    usermod -aG sudo "$u"
}

configure_passwordless_sudo() {
    local u="$1"
    local f="/etc/sudoers.d/90-${u}-nopasswd"
    local tmp

    # Validate the replacement before touching a previously working rule.
    tmp="$(mktemp "/etc/sudoers.d/.90-${u}-nopasswd.XXXXXX")"
    printf '%s\n' "${u} ALL=(ALL) NOPASSWD:ALL" > "$tmp"
    chmod 0440 "$tmp"
    if ! visudo -cf "$tmp" >/dev/null 2>&1; then
        print_err "sudoers configuration validation failed"
        rm -f -- "$tmp"
        return 1
    fi
    mv -f -- "$tmp" "$f"
}

# ══════════════════════════════════════════════════════════════════════════════
# SSH Functions
# ══════════════════════════════════════════════════════════════════════════════
install_pubkey() {
    local u="$1"
    local key="$2"
    local home_dir user_group ssh_dir auth_keys

    home_dir="$(getent passwd "$u" | cut -d: -f6)"
    [[ -n "$home_dir" && -d "$home_dir" ]] || {
        print_err "Cannot get home directory for user: $u"
        return 1
    }
    user_group="$(id -gn "$u")"
    ssh_dir="$home_dir/.ssh"
    auth_keys="$ssh_dir/authorized_keys"

    # Never write through a symlink controlled by the target account.
    if [[ -L "$ssh_dir" || -L "$auth_keys" ||
          ( -e "$ssh_dir" && ! -d "$ssh_dir" ) ||
          ( -e "$auth_keys" && ! -f "$auth_keys" ) ]]; then
        print_err "Unsafe .ssh or authorized_keys path (symlink or wrong type)"
        return 1
    fi

    print_action "Installing public key to ${auth_keys}"
    mkdir -p -- "$ssh_dir"
    chmod 700 "$ssh_dir"
    if [[ ! -e "$auth_keys" ]]; then
        : > "$auth_keys"
    fi
    chmod 600 "$auth_keys"

    if grep -Fqx -- "$key" "$auth_keys"; then
        print_info "Public key already exists (skipped)"
    else
        # Without a final newline, appending would corrupt the last key and
        # the new one.
        if [[ -s "$auth_keys" && -n "$(tail -c1 "$auth_keys")" ]]; then
            printf '\n' >> "$auth_keys"
        fi
        printf '%s\n' "$key" >> "$auth_keys"
        print_ok "Public key installed"
    fi

    # Do not recursively re-own unrelated private keys or other .ssh files.
    chown "$u:$user_group" "$ssh_dir" "$auth_keys"
}

# Newer OpenSSH prints keywords as "Port", older versions as "port".
effective_sshd_config() {
    local output
    output="$("$SSHD_BIN" -T -C "user=${1},host=localhost,addr=127.0.0.1")" || return 1
    awk '{ key = tolower($1); sub(/^[^[:space:]]+/, ""); print key $0 }' <<< "$output"
}

# Failed logins add up per source address, and an address is blocked once its
# total reaches min. The total decays every second, so size each failure to pass
# min on the last allowed attempt with some time to spare.
sshd_penalties() {
    local block=$(( BAN_MINUTES * 60 )) slots=$(( 2 * BAN_ATTEMPTS - 1 ))
    local failure="$(( (2 * block + slots - 1) / slots ))s" invalid=""
    # Newer versions score unknown user names separately.
    if [[ "$1" == *" invaliduser:"* ]]; then invalid=" invaliduser:${failure}"; fi
    echo "authfail:${failure}${invalid} min:${block}s max:$(( block * 6 ))s"
}

render_sshd_config() {
    local port="$1" permit_root="$2"
    cat <<EOF
# Managed by linux_ssh_init.sh
# Distribution: ${DISTRO}

${port}
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitRootLogin ${permit_root}
EOF
    if [[ "$BAN_BACKEND" == sshd ]]; then
        echo "PerSourcePenalties $(sshd_penalties "$SSHD_PENALTIES")"
    fi
}

install_sshd_config() {
    CONFIG_TEMP="$(mktemp "$SSHD_DROPIN_DIR/.00-harden-ssh.conf.XXXXXX")"
    render_sshd_config "$1" "$2" > "$CONFIG_TEMP"
    chmod 0644 "$CONFIG_TEMP"
    mv -f -- "$CONFIG_TEMP" "$CONFIG_FILE"
    CONFIG_TEMP=""
}

write_sshd_config() {
    local port="$1" permit_root="$2" effective="" ports file
    # sshd keeps the first value it reads, so sort before files such as
    # 50-cloud-init.conf. Earlier versions of this script used 99-.
    local dropin_file="$SSHD_DROPIN_DIR/00-harden-ssh.conf"
    local legacy_file="$SSHD_DROPIN_DIR/99-harden-ssh.conf"

    print_action "Writing sshd config"
    mkdir -p -- "$SSHD_DROPIN_DIR"
    for file in "$dropin_file" "$legacy_file"; do
        if [[ -L "$file" || ( -e "$file" && ! -f "$file" ) ]]; then
            print_err "Refusing to replace an unsafe sshd drop-in path"
            return 1
        fi
    done

    CONFIG_FILE="$dropin_file"
    if [[ -e "$CONFIG_FILE" ]]; then
        CONFIG_BACKUP="$(mktemp "$SSHD_DROPIN_DIR/.00-harden-ssh.rollback.XXXXXX")"
        cp -p -- "$CONFIG_FILE" "$CONFIG_BACKUP"
        CONFIG_HAD_PREVIOUS=1
    fi
    CONFIG_CHANGED=1
    if [[ -e "$legacy_file" ]] && grep -q '^# Managed by linux_ssh_init.sh' "$legacy_file"; then
        LEGACY_FILE="$legacy_file"
        LEGACY_BACKUP="$(mktemp "$SSHD_DROPIN_DIR/.99-harden-ssh.rollback.XXXXXX")"
        cp -p -- "$legacy_file" "$LEGACY_BACKUP"
        rm -f -- "$legacy_file"
    fi

    # Port directives add up. Repeating one that is already set elsewhere makes
    # sshd bind the port twice, so only add it when it is needed.
    install_sshd_config "# Port ${port} is already set by the rest of the SSH configuration" "$permit_root"
    effective="$(effective_sshd_config "$TARGET_USER" 2>/dev/null)" || effective=""
    ports="$(awk '$1 == "port" { print $2 }' <<< "$effective" | sort -u)"
    if [[ "$ports" != "$port" ]]; then
        install_sshd_config "Port ${port}" "$permit_root"
    fi
    print_ok "Config written: ${CONFIG_FILE}"
}

sshd_check() {
    print_action "Checking SSH syntax and effective settings"
    if ! "$SSHD_BIN" -t; then
        print_err "sshd configuration syntax check failed"
        return 1
    fi
    verify_sshd_effective || return 1
    print_ok "Configuration valid and effective"
}

# systemd refuses to start a unit that was restarted several times within a few
# seconds, which could leave SSH down after a rollback. Clear that count first.
restart_ssh_unit() {
    systemctl reset-failed "$SSH_SERVICE" 2>/dev/null || true
    systemctl restart "$SSH_SERVICE" 2>/dev/null
}

# True when systemd owns the SSH listening port (default since Ubuntu 22.10).
socket_activation_in_use() {
    systemctl is-active --quiet ssh.socket 2>/dev/null ||
        systemctl is-enabled --quiet ssh.socket 2>/dev/null
}

socket_ports() {
    systemctl show -p Listen --value ssh.socket 2>/dev/null |
        sed -nE '/^vsock/d; s/^.*:([0-9]+) \(Stream\)$/\1/p' | sort -un
}

# A socket that already listens on exactly the chosen port can stay in place.
needs_socket_switch() {
    socket_activation_in_use && [[ "$(socket_ports)" != "$SSH_PORT" ]]
}

# The port SSH uses now, or nothing if unknown. Prefer the port of this session;
# sudo usually drops SSH_CONNECTION.
detect_current_port() {
    local port="" effective SSHD_BIN
    if [[ -n "${SSH_CONNECTION:-}" ]]; then
        port="${SSH_CONNECTION##* }"
    elif systemctl is-active --quiet ssh.socket 2>/dev/null; then
        port="$(socket_ports)" || port=""
    else
        SSHD_BIN="$(command -v sshd || echo /usr/sbin/sshd)"
        effective="$(effective_sshd_config root 2>/dev/null)" || effective=""
        port="$(awk '$1 == "port" { print $2 }' <<< "$effective")"
    fi
    port="${port%%$'\n'*}"
    if is_valid_port "$port"; then echo "$port"; fi
}

# True when something other than SSH listens on the port.
port_used_by_other() {
    local listeners
    command -v ss >/dev/null 2>&1 || return 1
    listeners="$(ss -Htlnp "sport = :$1" 2>/dev/null)" || return 1
    [[ -n "$listeners" && "$listeners" != *'"sshd"'* ]] || return 1
    if [[ "$listeners" == *'"systemd"'* && $'\n'"$(socket_ports)"$'\n' == *$'\n'"$1"$'\n'* ]]; then
        return 1
    fi
}

# The socket can keep listening on the old port after ssh.service restarts, so
# let sshd own the port. Existing sessions survive; new logins pause briefly.
# rollback_on_exit undoes a partial switch.
switch_to_ssh_service() {
    print_action "Switching from ssh.socket to ssh.service"
    SOCKET_CHANGED=1
    # Enable the service first so SSH still starts after an unexpected reboot.
    if ! systemctl enable "$SSH_SERVICE" >/dev/null 2>&1; then
        print_err "Failed to enable ${SSH_SERVICE}.service"
        return 1
    fi
    if ! systemctl disable --now ssh.socket >/dev/null 2>&1; then
        print_err "Failed to disable ssh.socket"
        return 1
    fi
}

# Return to the original units. The socket cannot start while the service is
# running, so stop the service first and start it again if the socket fails.
restore_ssh_socket() {
    print_warn "Restoring ssh.socket activation"
    # Ubuntu generates the socket's ports from sshd_config on daemon-reload.
    systemctl daemon-reload || true
    if (( SOCKET_WAS_ENABLED == 1 )); then
        systemctl enable ssh.socket >/dev/null 2>&1 ||
            print_err "Could not re-enable ssh.socket; check it manually"
    fi
    if (( SOCKET_WAS_ACTIVE == 1 )); then
        systemctl stop "$SSH_SERVICE" 2>/dev/null || true
        if ! systemctl start ssh.socket 2>/dev/null; then
            print_err "Could not restart ssh.socket; falling back to ${SSH_SERVICE}.service"
            # Leave the service enabled so that SSH also survives a reboot.
            restart_ssh_unit
            return
        fi
    elif ! restart_ssh_unit; then
        return 1
    fi
    if (( SERVICE_WAS_ENABLED == 0 )); then
        systemctl disable "$SSH_SERVICE" >/dev/null 2>&1 || true
    fi
}

restart_sshd() {
    if (( SOCKET_ACTIVATION == 1 )); then
        switch_to_ssh_service || exit 1
    fi
    print_action "Restarting SSH service"
    if restart_ssh_unit; then
        print_ok "SSH service restarted"
    else
        print_err "Failed to restart SSH service"
        exit 1
    fi
    # A leftover unit dependency could pull the socket back in.
    if (( SOCKET_ACTIVATION == 1 )) && socket_activation_in_use; then
        print_err "ssh.socket is still active or enabled; check overrides in /etc/systemd/system/ssh.service.d"
        exit 1
    fi
}

open_ufw_if_present() {
    local port="$1" status
    command -v ufw >/dev/null 2>&1 || return 0
    # The status text is translated, so force English output.
    status="$(LC_ALL=C ufw status 2>/dev/null)" || return 0
    [[ "$status" == *"Status: active"* ]] || return 0
    print_action "Configuring UFW firewall"
    if ! ufw allow "${port}/tcp" >/dev/null; then
        print_err "UFW could not allow TCP ${port}"
        return 1
    fi
    print_ok "UFW: TCP ${port} allowed"
}

# OpenSSH 9.8+ blocks abusive addresses itself. Use sshguard on older versions.
select_ban_backend() {
    local effective
    BAN_BACKEND=""
    (( BAN_ATTEMPTS > 0 )) || return 0
    effective="$(effective_sshd_config root 2>/dev/null)" || effective=""
    SSHD_PENALTIES="$(awk '$1 == "persourcepenalties"' <<< "$effective")"
    if [[ -n "$SSHD_PENALTIES" ]]; then
        BAN_BACKEND=sshd
    else
        BAN_BACKEND=sshguard
    fi
}

# sshguard gives a failed key login for an existing user 2 points and a wrong
# user name 10 to 12. With passwords disabled, attacks on root would hardly
# count. Turn every failed connection into exactly one 10-point log line.
sshguard_logreader() {
    cat <<'EOF'
LOGREADER="LANG=C journalctl -afb -p info -n1 -t sshd -o cat | sed -uE '/^(Connection (closed|reset) by|Disconnected from) invalid user /d; /^Received disconnect .*[[]preauth[]]/d; s/^(Connection (closed|reset) by|Disconnected from) authenticating user (.*) ([^ ]+) port ([0-9]+).*[[]preauth[]]/Failed password for \3 from \4 port \5 ssh2/'"
EOF
}

# Runs after SSH is hardened. A failure here must not undo that work.
# shellcheck disable=SC2120 # The optional path is for the tests.
setup_sshguard() {
    local conf="${1:-/etc/sshguard/sshguard.conf}" tmp
    if systemctl is-active --quiet fail2ban 2>/dev/null; then
        print_warn "fail2ban is already running, so sshguard was not installed. Check that its sshd jail covers port ${SSH_PORT}."
        return 0
    fi
    print_action "Setting up sshguard"
    if ! command -v sshguard >/dev/null 2>&1; then
        apt_install sshguard nftables >/dev/null || return 1
    fi
    [[ -f "$conf" ]] || return 1
    tmp="$(mktemp "${conf}.XXXXXX")" || return 1
    # The file is a shell script in which the last assignment wins. Replace the
    # block from an earlier run and keep everything else.
    if ! { sed '/^# BEGIN linux_ssh_init.sh$/,/^# END linux_ssh_init.sh$/d' "$conf" &&
           printf '%s\n' "# BEGIN linux_ssh_init.sh" "$(sshguard_logreader)" "THRESHOLD=$(( BAN_ATTEMPTS * 10 ))" \
               "BLOCK_TIME=$(( BAN_MINUTES * 60 ))" "DETECTION_TIME=1800" \
               "# END linux_ssh_init.sh"; } > "$tmp"; then
        rm -f -- "$tmp"
        return 1
    fi
    chmod 0644 "$tmp" && mv -f -- "$tmp" "$conf" || return 1
    systemctl enable sshguard >/dev/null 2>&1 || return 1
    systemctl reset-failed sshguard >/dev/null 2>&1 || true
    systemctl restart sshguard >/dev/null 2>&1 || return 1
    sleep 1
    systemctl is-active --quiet sshguard || return 1
    print_ok "sshguard: block after ${BAN_ATTEMPTS} failures for ${BAN_MINUTES} min"
}

# Preflight and rollback are intentionally limited to the sshd drop-in.
# User accounts and authorized_keys are not deleted on an SSH failure.
preflight_ssh() {
    SSHD_BIN="$(command -v sshd || true)"
    if [[ -z "$SSHD_BIN" && -x /usr/sbin/sshd ]]; then
        SSHD_BIN="/usr/sbin/sshd"
    fi
    if [[ -z "$SSHD_BIN" ]] || ! command -v ssh-keygen >/dev/null 2>&1 ||
       ! command -v systemctl >/dev/null 2>&1; then
        print_err "Required tools: sshd, ssh-keygen, and systemctl"
        return 1
    fi
    # systemd creates this directory only while ssh.service runs, and sshd -t
    # fails without it. With ssh.socket, that is after the first connection.
    if [[ ! -d "$SSHD_RUN_DIR" ]]; then
        mkdir -m 0755 -- "$SSHD_RUN_DIR" || return 1
    fi
    if ! "$SSHD_BIN" -t; then
        print_err "Existing sshd configuration is invalid; not making changes"
        return 1
    fi
    # Only record the state here. The switch happens in restart_sshd, after the
    # new configuration has been validated.
    if needs_socket_switch; then
        SOCKET_ACTIVATION=1
        if systemctl is-active --quiet ssh.socket; then SOCKET_WAS_ACTIVE=1; fi
        if systemctl is-enabled --quiet ssh.socket 2>/dev/null; then SOCKET_WAS_ENABLED=1; fi
        if systemctl is-enabled --quiet "$SSH_SERVICE" 2>/dev/null; then SERVICE_WAS_ENABLED=1; fi
        print_info "ssh.socket is in use; it will be replaced by ${SSH_SERVICE}.service"
    fi
    select_ban_backend
}

verify_sshd_effective() {
    verify_sshd_for_user "$TARGET_USER" || return 1
    # Match User root may override PermitRootLogin even if the selected login
    # user is non-root. Verify the root context separately before restarting.
    if [[ "$TARGET_USER" != root ]]; then
        verify_sshd_for_user root || return 1
    fi
    return 0
}

verify_sshd_for_user() {
    local user="$1" effective key expected actual spec
    if ! effective="$(effective_sshd_config "$user")"; then
        print_err "Could not inspect effective sshd settings"
        return 1
    fi
    # OpenSSH uses the first value for most directives; Port may accumulate.
    # Detect ignored drop-ins, cloud-init overrides, and additional ports.
    for spec in "port:${SSH_PORT}" "passwordauthentication:no" \
                "kbdinteractiveauthentication:no" "pubkeyauthentication:yes" \
                "permitrootlogin:${PERMIT_ROOT}"; do
        key="${spec%%:*}"
        expected="${spec#*:}"
        actual="$(awk -v k="$key" '$1 == k { print $2 }' <<< "$effective")"
        # The same port may be listed twice; a different one is still an error.
        if [[ "$key" == port ]]; then actual="$(sort -u <<< "$actual")"; fi
        # OpenSSH versions differ in which spelling sshd -T emits for the
        # same key-only root login policy. Accept only the exact legacy alias;
        # do not conflate it with yes, no, forced-commands-only, or extra lines.
        if [[ "$key" == permitrootlogin ]]; then
            [[ "$actual" == without-password ]] && actual=prohibit-password
            [[ "$expected" == without-password ]] && expected=prohibit-password
        fi
        if [[ "$actual" != "$expected" ]]; then
            print_err "Effective ${key} is '${actual:-unset}', expected '${expected}'"
            print_info "Review earlier sshd_config.d files, Port directives, and Match blocks:"
            grep -nEi "^[[:space:]]*${key}[[:space:]=]" /etc/ssh/sshd_config "$SSHD_DROPIN_DIR"/*.conf 2>/dev/null >&2 || true
            return 1
        fi
    done
    # ListenAddress can carry its own port and then ignores Port.
    actual="$(awk '$1 == "listenaddress" { sub(/.*:/, "", $2); print $2 }' <<< "$effective" | sort -u)"
    if [[ -n "$actual" && "$actual" != "$SSH_PORT" ]]; then
        print_err "ListenAddress uses port ${actual//$'\n'/, }, expected ${SSH_PORT}; remove the port from ListenAddress"
        return 1
    fi
    [[ "$user" == "$TARGET_USER" ]] || return 0
    # The key goes to ~/.ssh/authorized_keys, so sshd has to read that file.
    actual="$(awk '$1 == "authorizedkeysfile"' <<< "$effective")"
    if [[ -n "$actual" && "$actual" != *".ssh/authorized_keys"* ]]; then
        print_err "sshd does not read ~/.ssh/authorized_keys (${actual})"
        return 1
    fi
    actual="$(awk '/^(allow|deny)(users|groups) / || (/^authenticationmethods / && $2 != "any")' <<< "$effective")"
    if [[ -n "$actual" ]]; then
        print_warn "Existing login restrictions apply; make sure ${user} can still log in:"
        printf '%s\n' "$actual" >&2
    fi
}

rollback_on_exit() {
    local status="$1"
    trap - EXIT
    if (( status != 0 && CONFIG_CHANGED == 1 )); then
        print_warn "Restoring previous SSH configuration after failure"
        if (( CONFIG_HAD_PREVIOUS == 1 )); then
            if ! mv -f -- "$CONFIG_BACKUP" "$CONFIG_FILE"; then
                print_err "Automatic rollback failed; restore ${CONFIG_BACKUP} manually!"
                CONFIG_BACKUP="" # Never delete the only copy after a failed restore.
            fi
        elif ! rm -f -- "$CONFIG_FILE"; then
            print_err "Automatic rollback failed; remove ${CONFIG_FILE} manually!"
        fi
        if [[ -n "$LEGACY_BACKUP" ]]; then
            if ! mv -f -- "$LEGACY_BACKUP" "$LEGACY_FILE"; then
                print_err "Automatic rollback failed; restore ${LEGACY_BACKUP} manually!"
            fi
            LEGACY_BACKUP=""
        fi
        # If the new service was started, restore its previous configuration.
        if (( SOCKET_CHANGED == 1 )); then
            if ! restore_ssh_socket; then
                print_err "Could not restore the previous SSH units; inspect them manually"
            fi
        elif (( SOCKET_ACTIVATION == 1 )); then
            : # Neither unit was touched, so the original listener still runs.
        elif ! restart_ssh_unit; then
            print_err "Could not restart the previous SSH service; inspect it manually"
        fi
    fi
    [[ -z "$CONFIG_TEMP" ]] || rm -f -- "$CONFIG_TEMP"
    [[ -z "$CONFIG_BACKUP" ]] || rm -f -- "$CONFIG_BACKUP"
    [[ -z "$LEGACY_BACKUP" ]] || rm -f -- "$LEGACY_BACKUP"
    exit "$status"
}

has_usable_sudo_password() {
    local status
    status="$(passwd -S "$1" 2>/dev/null)" || return 1
    # Debian/Ubuntu use P for an active account password, L/NP otherwise.
    [[ "$(awk '{print $2}' <<< "$status")" == "P" ]]
}

read_passwordless_sudo() {
    local answer=""
    echo -ne "${ARROW} Grant NOPASSWD:ALL sudo to ${TARGET_USER}? [y/N]: " >&2
    read -r answer || return 1
    [[ "${answer,,}" == "y" ]]
}

# ══════════════════════════════════════════════════════════════════════════════
# Interactive Input Functions
# ══════════════════════════════════════════════════════════════════════════════
read_port() {
    local default_port="${1:-22}" current_port="${2:-}"
    local port=""

    if [[ -n "$current_port" ]]; then
        echo -e "${ARROW} Current SSH port: ${current_port} (enter it to keep it)" >&2
    fi

    while true; do
        echo -ne "${ARROW} SSH port [${default_port}]: " >&2
        read -r port || return 1
        port="${port:-$default_port}"

        if is_valid_port "$port"; then
            if [[ "$port" == "$current_port" ]]; then
                break
            elif port_used_by_other "$port"; then
                print_warn "Port ${port} is already used by another program. Choose a different port."
            elif (( port < 1024 )) && (( port != 22 )); then
                print_warn "Port ${port} is a privileged port (< 1024)"
                echo -ne "   Continue anyway? [y/N]: " >&2
                read -r confirm || return 1
                [[ "${confirm,,}" == "y" ]] && break
            else
                break
            fi
        else
            print_warn "Invalid port. Please enter a number between 1-65535."
        fi
    done

    echo "$port"
}

read_username() {
    local default_user="$1"
    local username=""

    while true; do
        echo -ne "${ARROW} Login user [${default_user}]: " >&2
        read -r username || return 1
        username="${username:-$default_user}"

        if is_valid_username "$username"; then
            break
        else
            print_warn "Invalid username. Use lowercase letters, numbers, underscore, hyphen."
        fi
    done

    echo "$username"
}

read_permit_root() {
    echo -e "${ARROW} Root login policy:" >&2
    echo "   1) Allow root with key only (prohibit-password)" >&2
    echo "   2) Disable root login completely (no)" >&2

    local choice=""
    while true; do
        echo -ne "${ARROW} Select [1]: " >&2
        read -r choice || return 1
        choice="${choice:-1}"

        case "$choice" in
            1) echo "prohibit-password"; return ;;
            2) echo "no"; return ;;
            *) print_warn "Please enter 1 or 2" ;;
        esac
    done
}

read_number() {
    local prompt="$1" default="$2" min="$3" max="$4" value=""
    while true; do
        echo -ne "${ARROW} ${prompt} [${default}]: " >&2
        read -r value || return 1
        value="${value:-$default}"
        if [[ "$value" =~ ^[1-9][0-9]{0,4}$ ]] && (( value >= min && value <= max )); then
            echo "$value"
            return 0
        fi
        print_warn "Please enter a number between ${min} and ${max}"
    done
}

# Prints "<attempts> <minutes>", or "0 0" when blocking is off.
read_ban_policy() {
    local choice="" attempts minutes
    echo -e "${ARROW} Block IP addresses that repeatedly fail to log in:" >&2
    echo "   1) On (built into OpenSSH 9.8+, sshguard on older versions)" >&2
    echo "   2) Do not configure" >&2
    while true; do
        echo -ne "${ARROW} Select [1]: " >&2
        read -r choice || return 1
        case "${choice:-1}" in
            1) break ;;
            2) echo "0 0"; return ;;
            *) print_warn "Please enter 1 or 2" ;;
        esac
    done
    attempts="$(read_number "Failed logins before blocking" 5 2 20)" || return 1
    minutes="$(read_number "Block duration in minutes" 10 1 1440)" || return 1
    echo "$attempts $minutes"
}

read_pubkey() (
    echo -e "${ARROW} Paste your SSH public key (ssh-ed25519/ssh-rsa/ecdsa), then press Enter:" >&2
    local key="" line="" tail="" paste_start=$'\033[200~' paste_end=$'\033[201~'
    local terminal=0
    if [[ -t 0 ]]; then
        terminal=1
        # Bash read -e truncates a multiline Readline paste to its first
        # line. Handle terminal bracket markers explicitly instead, so extra
        # keys cannot be accepted by silently dropping the rest of the paste.
        printf '\033[?2004h' >&2
        trap 'printf "\033[?2004l" >&2' EXIT
        trap 'exit 130' INT
        trap 'exit 143' TERM
        print_info "Input hidden; review the key fingerprint before applying." >&2
    fi

    while true; do
        echo -ne "   " >&2
        if (( terminal )); then
            IFS= read -r -s key || return 1
            printf '\n' >&2
            if [[ "$key" == "$paste_start"* ]]; then
                key="${key#"$paste_start"}"
                # A paste may contain CRLF or multiple trailing blank lines.
                # Its closing marker arrives with the next explicit Enter
                # unless the clipboard already contains a newline after it.
                while [[ "$key" != *"$paste_end"* ]]; do
                    IFS= read -r -s line || return 1
                    key+=$'\n'"$line"
                done
                tail="${key#*"$paste_end"}"
                key="${key%%"$paste_end"*}"
                if [[ "$tail" == *[![:space:]]* ]]; then
                    print_warn "Unexpected input after paste; paste one key again."
                    continue
                fi
            else
                # A terminal without bracketed-paste support can queue several
                # lines. Collect them before validation rather than let them
                # become answers to later prompts.
                while IFS= read -r -s -t 0.1 line; do
                    key+=$'\n'"$line"
                done
            fi
        else
            IFS= read -r key || return 1
        fi
        # Trim surrounding whitespace (including clipboard CR/LF). Never
        # concatenate nonblank lines or accept more than one public key.
        key="${key#"${key%%[![:space:]]*}"}"
        key="${key%"${key##*[![:space:]]}"}"
        [[ -n "$key" ]] || continue

        if validate_pubkey "$key"; then
            printf '%s\n' "$key"
            return 0
        fi
        print_warn "Invalid public key. Paste exactly one complete OpenSSH public key; cannot bypass validation."
    done
)

confirm_apply() {
    local answer="" fingerprint ban="not configured"
    if (( BAN_ATTEMPTS > 0 )); then
        ban="block for ${BAN_MINUTES} min after ${BAN_ATTEMPTS} failed logins"
    fi
    fingerprint="$(ssh-keygen -lf - <<< "$PUBKEY" | awk '{print $1, $2, $NF}')" || return 1
    echo "" >&2
    printf '%s\n' "Review before applying:" \
        "  SSH port: $SSH_PORT" "  Login user: $TARGET_USER" \
        "  PermitRootLogin: $PERMIT_ROOT" "  Public key: $fingerprint" \
        "  Brute-force protection: $ban" \
        "  APT mirror: $APT_MIRROR (only if packages must be installed)" >&2
    if needs_socket_switch; then
        echo "  SSH activation: ssh.socket will be disabled and replaced by ssh.service" >&2
    fi
    # If a terminal does not support bracketed paste, discard any already
    # buffered input before presenting the confirmation prompt. A pipeline
    # remains supported with an explicit APPLY line.
    if [[ -t 0 ]]; then
        while IFS= read -r -t 0.05 answer; do :; done
    fi
    while true; do
        echo -ne "${ARROW} Type APPLY to continue, or n to cancel: " >&2
        IFS= read -r answer || return 1
        answer="${answer%$'\r'}"
        case "$answer" in
            APPLY) return 0 ;;
            n|N|no|NO) return 1 ;;
            '') ;; # Pasted trailing line breaks must never confirm.
            *) print_warn "Only the explicit word APPLY confirms this change." ;;
        esac
    done
}

parse_args() {
    while (($#)); do
        case "$1" in
            --mirror)
                if (($# < 2)); then print_err "--mirror requires default, tuna, or ustc"; return 1; fi
                APT_MIRROR="$2"; shift 2 ;;
            --mirror=*) APT_MIRROR="${1#*=}"; shift ;;
            -h|--help)
                printf 'Usage: sudo bash %s [--mirror default|tuna|ustc]\n' "$0"
                exit 0 ;;
            *) print_err "Unknown option: $1"; return 1 ;;
        esac
    done
    case "$APT_MIRROR" in
        default|tuna|ustc) ;;
        *) print_err "Unsupported mirror: $APT_MIRROR (use default, tuna, or ustc)"; return 1 ;;
    esac
}

# ══════════════════════════════════════════════════════════════════════════════
# Main
# ══════════════════════════════════════════════════════════════════════════════
main() {
    parse_args "$@"
    # Pre-flight checks
    require_root
    detect_distro

    local distro_name
    distro_name="$(get_distro_name)"

    # Header
    print_header "SSH Hardening (Interactive)"
    print_info "Detected: ${distro_name}"

    # ─────────────────────────────────────────────────────────────────────────
    # Step 1: SSH Port
    # ─────────────────────────────────────────────────────────────────────────
    print_step 1 "SSH Port"
    # Keep a custom port by default; only suggest moving away from 22.
    local current_port default_port
    current_port="$(detect_current_port)" || current_port=""
    default_port="${current_port:-10022}"
    if [[ "$default_port" == 22 ]]; then default_port=10022; fi
    SSH_PORT="$(read_port "$default_port" "$current_port")"

    # ─────────────────────────────────────────────────────────────────────────
    # Step 2: Login User
    # ─────────────────────────────────────────────────────────────────────────
    print_step 2 "Login User"
    local default_user
    default_user="$(default_target_user)"
    TARGET_USER="$(read_username "$default_user")"

    # ─────────────────────────────────────────────────────────────────────────
    # Step 3: Root Login Policy
    # ─────────────────────────────────────────────────────────────────────────
    print_step 3 "Root Login Policy"
    PERMIT_ROOT="$(read_permit_root)"
    print_info "PermitRootLogin: ${PERMIT_ROOT}"

    # Sanity check
    if [[ "$PERMIT_ROOT" == "no" && "$TARGET_USER" == "root" ]]; then
        echo ""
        print_err "Configuration conflict detected!"
        print_info "You chose to disable root login but selected root as login user."
        print_info "This would lock you out. Please use a non-root user."
        exit 1
    fi

    # ─────────────────────────────────────────────────────────────────────────
    # Step 4: Brute-force Protection
    # ─────────────────────────────────────────────────────────────────────────
    print_step 4 "Brute-force Protection"
    local ban_policy
    ban_policy="$(read_ban_policy)"
    BAN_ATTEMPTS="${ban_policy% *}"
    BAN_MINUTES="${ban_policy#* }"

    # ─────────────────────────────────────────────────────────────────────────
    # Step 5: Public Key
    # ─────────────────────────────────────────────────────────────────────────
    print_step 5 "Public Key"
    PUBKEY="$(read_pubkey)"
    if ! confirm_apply; then
        print_warn "Cancelled before making changes."
        return 1
    fi

    # ─────────────────────────────────────────────────────────────────────────
    # Step 6: Apply Configuration
    # ─────────────────────────────────────────────────────────────────────────
    print_step 6 "Apply Configuration"

    # Abort before touching accounts or configuration if SSH is not healthy.
    preflight_ssh
    trap 'rollback_on_exit "$?"' EXIT
    print_warn "Check any cloud security group and retain this session until a new login succeeds."

    # User setup
    if [[ "$TARGET_USER" != "root" ]]; then
        ensure_sudo_installed
        create_user_if_missing "$TARGET_USER"
        ensure_user_in_sudo_group "$TARGET_USER"
        if read_passwordless_sudo; then
            configure_passwordless_sudo "$TARGET_USER"
            print_ok "Passwordless sudo explicitly enabled"
        else
            if [[ "$PERMIT_ROOT" == "no" ]] &&
               [[ ! -e "/etc/sudoers.d/90-${TARGET_USER}-nopasswd" ]] &&
               ! has_usable_sudo_password "$TARGET_USER"; then
                print_err "Root SSH is disabled and this user has no usable sudo password."
                print_info "Set a password with 'passwd ${TARGET_USER}' or rerun and opt in to passwordless sudo."
                return 1
            fi
            print_warn "Passwordless sudo not added. Set an account password with passwd if sudo is needed."
            if [[ -e "/etc/sudoers.d/90-${TARGET_USER}-nopasswd" ]]; then
                print_warn "A pre-existing passwordless sudo rule remains; review it manually."
            fi
        fi
        print_ok "User added to sudo group"
    else
        create_user_if_missing "$TARGET_USER"
    fi

    # Install public key
    install_pubkey "$TARGET_USER" "$PUBKEY"

    # SSH configuration
    write_sshd_config "$SSH_PORT" "$PERMIT_ROOT"
    sshd_check

    # Firewall
    open_ufw_if_present "$SSH_PORT"

    # Restart SSH
    restart_sshd
    # The rollback trap can now remove the temporary backup on clean exit.
    CONFIG_CHANGED=0

    if [[ "$BAN_BACKEND" == sshd ]]; then
        print_ok "sshd: block after ${BAN_ATTEMPTS} failed logins for ${BAN_MINUTES} min"
    elif [[ "$BAN_BACKEND" == sshguard ]] && ! setup_sshguard; then
        print_warn "Could not set up sshguard; SSH hardening itself is complete. Try: apt install sshguard"
    fi

    # Set cloud warning flag
    CLOUD_WARNING=1

    # Success footer
    print_footer_success
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
