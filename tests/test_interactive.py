#!/usr/bin/env python3
"""Regression check for interactive bracketed paste, without touching SSH."""

import os
import pty
import select
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read_until(fd, marker, timeout=8):
    output = b""
    deadline = time.monotonic() + timeout
    while marker not in output and time.monotonic() < deadline:
        if not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
            break
        output += os.read(fd, 4096)
    assert marker in output, repr(output)
    return output


def no_activity(proc, fd):
    assert proc.poll() is None, "script exited without explicit confirmation"
    if select.select([fd], [], [], 0.2)[0]:
        output = os.read(fd, 4096)
        assert b"APPLIED" not in output, repr(output)
    assert proc.poll() is None, "script exited without explicit confirmation"


with tempfile.TemporaryDirectory() as tmp:
    keyfile = Path(tmp) / "test_key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(keyfile)], check=True)
    key = keyfile.with_suffix(".pub").read_bytes().strip()
    master, slave = pty.openpty()
    with subprocess.Popen(
        [
            "bash", "-c",
            'source ./linux_ssh_init.sh; '
            'SSH_PORT=10022 TARGET_USER=root PERMIT_ROOT=prohibit-password; '
            'PUBKEY="$(read_pubkey)"; confirm_apply && echo APPLIED',
        ],
        cwd=ROOT,
        stdin=slave,
        stdout=slave,
        stderr=slave,
        env={**os.environ, "TERM": "xterm-256color", "INPUTRC": "/dev/null"},
    ) as proc:
        os.close(slave)
        try:
            read_until(master, b"\x1b[?2004h")
            # A pasted second public key must be rejected, not concatenated.
            os.write(master, b"\x1b[200~" + key + b"\n" + key + b"\n\x1b[201~\r")
            read_until(master, b"Invalid public key")
            os.write(master, b"\x1b[200~" + key + b"\n\n\x1b[201~")
            no_activity(proc, master)
            os.write(master, b"\r")  # Finish editing, not confirmation.
            read_until(master, b"Type APPLY to continue")
            os.write(master, b"\r\r")  # Surplus Enter presses cannot apply.
            read_until(master, b"Type APPLY to continue")
            no_activity(proc, master)
            os.write(master, b"APPLY\r")
            read_until(master, b"APPLIED")
            assert proc.wait(timeout=5) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
            os.close(master)

print("Interactive multiline-paste and explicit-confirmation check passed.")
