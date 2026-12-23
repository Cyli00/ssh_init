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
    if main <<< "$(printf '\n\n1\n%s\r\n\n\nn' "$key")" >/dev/null 2>&1; then
        die "blank paste/cancellation unexpectedly ran main"
    fi
    [[ ! -s "$tmp/actions" ]] || die "mutating call before explicit confirmation"

    main <<< "$(printf '\n\n1\n%s\r\n\nAPPLY' "$key")" >/dev/null 2>&1
    grep -Fxq 'config 10022 prohibit-password' "$tmp/actions" || die "root workflow failed"
    grep -Fxq 'restart' "$tmp/actions" || die "root workflow failed to restart"
    : > "$tmp/actions"
    main --mirror tuna <<< "$(printf '10022\ntestuser\n2\n%s\r\n\nAPPLY\ny' "$key")" >/dev/null 2>&1
    grep -Fxq 'config 10022 no' "$tmp/actions" || die "non-root workflow failed"
    grep -Fxq "nopasswd testuser" "$tmp/actions" || die "non-root sudo workflow failed"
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
    expect_accept install_sudo_with_mirror ustc "$tmp/etc-apt"
    [[ "$(wc -l < "$tmp/apt-invocations")" -eq 2 ]] || die "APT update/install mismatch"
    [[ "$(cut -d' ' -f2 "$tmp/apt-invocations" | sort -u | wc -l)" -eq 1 ]] || die "APT used different source snapshots"
    [[ ! -e "$(tail -n1 "$tmp/apt-invocations" | cut -d' ' -f2)" ]] || die "temporary APT files not cleaned"
    : > "$tmp/apt-invocations"
    FAIL_UPDATE=1
    expect_reject install_sudo_with_mirror ustc "$tmp/etc-apt"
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
