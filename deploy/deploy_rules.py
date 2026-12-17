#!/usr/bin/env python3
"""Upload a signed TrustAV rules pack to the update server without touching
anything except /var/www/trustav-updates (and the uploaded temporary file in
the SSH user's home directory).

Credentials are read from the environment and never written to disk:
  TRUSTAV_SSH_PASSWORD      SSH/sudo password (or use TRUSTAV_SSH_KEY)
  TRUSTAV_SSH_KEY           path to an SSH private key
  TRUSTAV_SSH_HOSTKEY_SHA256  base64 SHA-256 fingerprint of the server host key
                              (the "SHA256:..." form shown by ssh-keygen -lf)

Example:
  python deploy/deploy_rules.py --host 195.209.208.162 --user ubuntuuser \
      --pack dist/rules/trustav-rules-2026.12.17.1.tavpack --domain updates.example.ru
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import os
import posixpath
import shlex
import sys
import uuid
from pathlib import Path


def host_fingerprint(key) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="195.209.208.162")
    ap.add_argument("--port", type=int, default=22)
    ap.add_argument("--user", default="ubuntuuser")
    ap.add_argument("--pack", required=True, help="local .tavpack file")
    ap.add_argument("--remote-dir", default="/var/www/trustav-updates")
    ap.add_argument("--domain", default="", help="HTTPS domain for post-upload verification")
    ap.add_argument("--hostkey", default=os.environ.get("TRUSTAV_SSH_HOSTKEY_SHA256", ""))
    args = ap.parse_args()

    pack = Path(args.pack)
    if not pack.is_file():
        print(f"Pack not found: {pack}", file=sys.stderr)
        return 1
    if not args.hostkey:
        print(
            "Set --hostkey or TRUSTAV_SSH_HOSTKEY_SHA256 to the expected SHA256:... host-key "
            "fingerprint. The upload is aborted so a wrong server is never modified.",
            file=sys.stderr,
        )
        return 1

    try:
        import paramiko  # type: ignore
    except ImportError:
        print("paramiko is required: pip install paramiko", file=sys.stderr)
        return 1

    password = os.environ.get("TRUSTAV_SSH_PASSWORD", "")
    key_path = os.environ.get("TRUSTAV_SSH_KEY", "")
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            args.host,
            port=args.port,
            username=args.user,
            password=password if not key_path else None,
            key_filename=key_path or None,
            timeout=15,
            banner_timeout=15,
            auth_timeout=15,
            look_for_keys=False,
            allow_agent=False,
        )
    except Exception as exc:  # noqa: BLE001
        print(f"SSH connection/authentication failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    transport = client.get_transport()
    assert transport is not None
    fp = host_fingerprint(transport.get_remote_server_key())
    if fp != args.hostkey:
        print(f"Host key mismatch: got {fp}, expected {args.hostkey}. Aborting.", file=sys.stderr)
        client.close()
        return 3
    print(f"Host key verified: {fp}")

    try:
        sftp = client.open_sftp()
        home = sftp.normalize(".")
        remote_tmp = posixpath.join(home, f"trustav-upload-{uuid.uuid4().hex}.tavpack")
        sftp.put(str(pack), remote_tmp)
        sftp.close()

        remote_dir = args.remote_dir.rstrip("/")
        if not remote_dir.startswith("/var/www/"):
            raise SystemExit("Refusing remote-dir outside /var/www")
        versioned = posixpath.join(remote_dir, "packs", pack.name)
        stable_new = posixpath.join(remote_dir, "stable", ".trustav-rules.tavpack.new")
        stable = posixpath.join(remote_dir, "stable", "trustav-rules.tavpack")
        q = shlex.quote
        inner = (
            "set -e; "
            f"install -d -m 755 -o www-data -g www-data {q(remote_dir + '/stable')} {q(remote_dir + '/packs')}; "
            f"install -m 644 -o www-data -g www-data {q(remote_tmp)} {q(versioned)}; "
            f"cp {q(versioned)} {q(stable_new)}; "
            f"mv -f {q(stable_new)} {q(stable)}; "
            f"rm -f {q(remote_tmp)}"
        )
        sudo_cmd = f"sudo -S -p '' bash -c {q(inner)}"
        stdin, stdout, stderr = client.exec_command(sudo_cmd, timeout=60)
        stdin.write(password + "\n")
        stdin.flush()
        out = stdout.read().decode("utf-8", "replace")
        err = stderr.read().decode("utf-8", "replace")
        code = stdout.channel.recv_exit_status()
        if code != 0:
            print(f"Remote install failed (exit {code}).", file=sys.stderr)
            if err.strip():
                print(err.strip()[:2000], file=sys.stderr)
            return 4
        print(f"Uploaded {pack.name} -> {versioned}")
        print(f"Updated latest pointer: {stable}")
    finally:
        client.close()

    if args.domain:
        import urllib.request

        url = f"https://{args.domain}/stable/trustav-rules.tavpack"
        try:
            with urllib.request.urlopen(url, timeout=25) as resp:
                data = resp.read()
            local_hash = hashlib.sha256(pack.read_bytes()).hexdigest()
            remote_hash = hashlib.sha256(data).hexdigest()
            if local_hash != remote_hash:
                print(f"HTTPS verification mismatch: local {local_hash}, remote {remote_hash}", file=sys.stderr)
                return 5
            print(f"HTTPS verified: {url} sha256={remote_hash}")
        except Exception as exc:  # noqa: BLE001
            print(f"HTTPS verification failed: {exc}", file=sys.stderr)
            return 5
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
