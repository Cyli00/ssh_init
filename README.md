# SSH Init

一键 SSH 加固脚本，支持 Debian 和 Ubuntu 系统。

## 功能

- 修改 SSH 端口，或继续使用当前端口
- 创建/配置登录用户
- 配置公钥认证（禁用密码登录）
- 配置 Root 登录策略
- 可选择配置 sudo 免密码（默认不启用）
- 自动配置 UFW 防火墙（如已启用）
- 自动封禁反复登录失败的 IP（OpenSSH 9.8+ 使用内置功能，旧版本使用轻量的 sshguard）
- 国内网络可选清华 TUNA / 中科大 USTC 的 APT 镜像（仅安装缺失的 sudo / sshguard）
- 公钥粘贴兼容末尾换行与 CRLF，展示指纹后必须显式确认

## 支持系统

- Debian 11/12
- Ubuntu 20.04/22.04/24.04/26.10
- 其他基于 Debian/Ubuntu 的发行版

## 使用方法

```bash
# 从 GitHub 官方地址下载脚本
curl -fL --retry 3 -o linux_ssh_init.sh \
  https://raw.githubusercontent.com/Cyli00/ssh_init/refs/heads/main/linux_ssh_init.sh

# 检查脚本内容后运行（已是 root 时不需要 sudo）
sudo bash linux_ssh_init.sh
```

### 国内网络镜像加速（可选）

```bash
# 已下载脚本后，在 root 会话中运行
bash linux_ssh_init.sh --mirror tuna  # 清华大学
# 或
bash linux_ssh_init.sh --mirror ustc  # 中国科学技术大学

# 保持系统现有 APT 源（默认）
bash linux_ssh_init.sh --mirror default
```

- 仅在需要安装 sudo 或 sshguard 时，才会实际使用镜像加速。
- 支持 Debian、Ubuntu 常见官方 APT 地址（包括 ARM 的 ubuntu-ports）及传统 `.list`、DEB822 `.sources` 格式；只在临时 APT 源配置与索引中替换普通发行版仓库，不永久改写 `/etc/apt`，不替换安全更新源或自定义第三方源，不关闭签名验证。如果源混合普通与安全更新套件，整个 stanza 保持原样。
- 常见源之外的地址保持原样；镜像不可用或更新失败时中止，不会悄悄更换源。旧版或 EOL 系统可能不再有镜像；可按发行版实际支持情况处理后重试。
- APT 镜像不涉及脚本本身的 GitHub 下载。如果服务器访问 GitHub 不畅，建议在能访问 GitHub 的电脑上下载并检查脚本，再通过已有 SSH 会话使用 `scp linux_ssh_init.sh root@SERVER_IP:~/`（自定义端口用 `scp -P PORT ...`）上传。不要以 root 权限执行来源不明的 GitHub 代理脚本。

## 交互流程

```
══════════════════════════════════════════════════
   SSH Hardening (Interactive)
══════════════════════════════════════════════════

→ Detected: Debian GNU/Linux 12 (bookworm)

[1/6] SSH Port
→ Current SSH port: 22 (enter it to keep it)
→ SSH port [10022]:

[2/6] Login User
→ Login user [root]:

[3/6] Root Login Policy
→ Root login policy:
   1) Allow root with key only (prohibit-password)
   2) Disable root login completely (no)
→ Select [1]:

[4/6] Brute-force Protection
→ Block IP addresses that repeatedly fail to log in:
   1) On (built into OpenSSH 9.8+, sshguard on older versions)
   2) Do not configure
→ Select [1]:
→ Failed logins before blocking [5]:
→ Block duration in minutes [10]:

[5/6] Public Key
→ Paste your SSH public key (ssh-ed25519/ssh-rsa/ecdsa), then press Enter:
   ssh-ed25519 AAAA... user@host

Review before applying:
  SSH port: 10022
  Login user: root
  PermitRootLogin: prohibit-password
  Public key: 256 SHA256:... (ED25519)
  Brute-force protection: block for 10 min after 5 failed logins
  APT mirror: default (only if packages must be installed)
→ Type APPLY to continue, or n to cancel: APPLY

[6/6] Apply Configuration
...

──────────────────────────────────────────────────
✔ SSH hardening completed successfully

Test in a NEW terminal:
  ssh -p 10022 root@<SERVER_IP>

⚠ Do NOT close this session until confirmed.
──────────────────────────────────────────────────
```

## 端口与防暴力破解

- 当前端口为 22 时，直接回车使用 10022，输入 22 则保持不变；当前为其他端口时，直接回车保持不变。端口被其他程序占用时会要求重新输入。
- 默认在约 5 次登录失败后封禁来源 IP 10 分钟，可在交互时修改（2–20 次，1–1440 分钟），或选择不配置。
- OpenSSH 9.8 及以后使用内置的 `PerSourcePenalties`，无需安装软件，封禁只影响 SSH；旧版本安装 `sshguard`，封禁会阻断该 IP 的所有入站连接。
- 已运行 fail2ban 时，旧版本系统上不会再安装 sshguard；更换端口后请确认 fail2ban 的 sshd jail 覆盖新端口。
- 失败次数按来源 IP 累计，多人共用出口 IP 时可能互相影响。

## 安全保护

- 公钥必须能通过 `ssh-keygen` 校验；无效密钥不能强行跳过。只粘贴一条完整的 OpenSSH 公钥，首尾空白、CRLF、空行会被忽略，不应粘贴私钥或多条公钥。支持 bracketed paste 的终端会收集完整粘贴内容，拒绝包含第二条公钥的输入。输入过程不回显，确认时展示指纹。
- 检查端口、用户、Root 策略、公钥 SHA256 指纹后，手动输入大写 `APPLY` 并回车才开始修改；粘贴遗留的空行不会确认，输入 `n` 或 EOF 会取消。
- `sshd -T` 输出 `without-password` 与 `prohibit-password` 视为等价，不会因此误回滚；实际的非等价配置仍会中止。
- 在写入 SSH 配置之前会检测原始配置和 socket activation；若 `ssh.socket`（Ubuntu 22.10 及以后默认）监听的端口与所选端口不同，会在确认界面提示，并在新配置校验通过后自动切换到 `ssh.service`；变更后检查 `sshd -t` 和 `sshd -T` 的有效参数
- 若 SSH 检查、socket 切换或服务重启失败，自动恢复此前的本脚本管理的配置文件，以及原来的 `ssh.socket` / `ssh.service` 状态（不会删除新建用户或已安装的密钥）
- 非 root 用户的 `NOPASSWD:ALL` 需要明确确认；若禁用 root SSH，目标用户必须具备可用的 sudo 提权方式
- 遇到 `.ssh` 或 `authorized_keys` 符号链接会拒绝执行，避免写入意外位置

## 限制与操作前检查

- **自动回滚只覆盖本脚本写入的 sshd drop-in 和 `ssh.socket` / `ssh.service` 状态**，不能自动恢复防火墙规则、账户或云平台安全组
- 配置写入 `/etc/ssh/sshd_config.d/00-harden-ssh.conf`，优先于 `50-cloud-init.conf` 等文件；旧版本写入的 `99-harden-ssh.conf` 会自动迁移。其他位置若仍有冲突的设置（例如另一个 `Port`），这种情况会中止，请先手动检查现有设置。对于非 root 目标用户也检查 root 的 localhost 匹配上下文；其他远程地址或 Match 条件仍需实际连接验证。
- 从 `ssh.socket` 切换到 `ssh.service` 时，新连接会短暂中断，已有会话不受影响；脚本不会修改 socket 的监听端口。如需恢复 socket activation，运行 `systemctl disable --now ssh.service; systemctl enable --now ssh.socket`
- 若拒绝免密 sudo，必须给新用户设置密码才能使用常规 sudo；特别是在禁用 root 登录前
- 请预先在云安全组放行目标 TCP 端口，并保持现有 SSH 会话连接
- `bash tests/test_hardening.sh` 和 `python3 tests/test_interactive.py` 可运行不需要 root 权限的回归检查（后者模拟真实终端粘贴）；它们不能代替真实 Debian/Ubuntu 主机上的端到端验证

## 注意事项

- 必须以 root 权限运行
- 配置完成后，请在**新终端**测试连接，确认无误后再关闭当前会话
- 如使用云服务器，需在安全组中放行新的 SSH 端口

## License

MIT
