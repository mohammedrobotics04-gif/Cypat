#!/usr/bin/env python3
"""Forensics-question helper for CyberPatriot Linux images (read-only, never changes anything).

  python3 cp_forensics.py questions          show every Forensics Question on the Desktops
  python3 cp_forensics.py decode TEXT        try base64 / base32 / hex / binary / rot13 / url / caesar
  python3 cp_forensics.py hash FILE          md5 / sha1 / sha256 / sha512 of a file
  python3 cp_forensics.py port 1337          which program/file/user/service is listening on a port
  python3 cp_forensics.py file PATH          owner, permissions, dates, package, hashes of a file
  python3 cp_forensics.py user NAME          uid, groups, sudo, shell, password age, last login, files
  python3 cp_forensics.py find NAME          find files whose name contains NAME (whole disk)
  python3 cp_forensics.py grep TEXT [DIR]    find files containing TEXT (default /home /etc /opt /var/www /srv)
  python3 cp_forensics.py recent [DAYS]      files changed in the last DAYS days (default 30) in key folders
  python3 cp_forensics.py suid               SUID/SGID programs not installed by a package or unusual

Use sudo for anything under /root, /etc/shadow, other users' homes or process info.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import grp
import hashlib
import os
import pwd
import re
import string
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))


def sh(args: list[str], timeout: int = 120) -> str:
    try:
        return subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=timeout).stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def printable(b: bytes) -> str | None:
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if s and sum(c in string.printable for c in s) / len(s) > 0.9:
        return s
    return None


def decode_all(text: str) -> list[tuple[str, str]]:
    t = text.strip()
    out: list[tuple[str, str]] = []
    compact = re.sub(r"\s+", "", t)
    tries = []
    try:
        tries.append(("base64", base64.b64decode(compact + "=" * (-len(compact) % 4), validate=True)))
    except (binascii.Error, ValueError):
        pass
    try:
        tries.append(("base64 (url-safe)", base64.urlsafe_b64decode(compact + "=" * (-len(compact) % 4))))
    except (binascii.Error, ValueError):
        pass
    try:
        tries.append(("base32", base64.b32decode(compact.upper() + "=" * (-len(compact) % 8))))
    except (binascii.Error, ValueError):
        pass
    h = re.sub(r"(0x|\\x|[\s:,-])", "", t)
    if re.fullmatch(r"(?i)[0-9a-f]+", h or "x") and len(h) % 2 == 0:
        tries.append(("hex", bytes.fromhex(h)))
    bits = re.sub(r"\s+", "", t)
    if re.fullmatch(r"[01]+", bits or "x") and len(bits) % 8 == 0:
        tries.append(("binary", int(bits, 2).to_bytes(len(bits) // 8, "big")))
    if re.fullmatch(r"[0-7 ]+", t) and " " in t:
        try:
            tries.append(("octal", bytes(int(x, 8) for x in t.split())))
        except ValueError:
            pass
    if re.fullmatch(r"[0-9 ]+", t) and " " in t:
        try:
            tries.append(("decimal ASCII", bytes(int(x) for x in t.split())))
        except ValueError:
            pass
    for name, b in tries:
        s = printable(b)
        if s:
            out.append((name, s))
    if "%" in t:
        out.append(("url", urllib.parse.unquote(t)))
    out.append(("rot13", codecs.encode(t, "rot13")))
    if re.search(r"[A-Za-z]", t):
        for k in range(1, 26):
            if k == 13:
                continue
            shifted = "".join(chr((ord(c) - b + k) % 26 + b) if c.isalpha() else c
                              for c in t for b in [65 if c.isupper() else 97])
            out.append((f"caesar +{k}", shifted))
    return out


def file_hashes(path: str) -> dict[str, str]:
    algos = {n: hashlib.new(n) for n in ("md5", "sha1", "sha256", "sha512")}
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            for a in algos.values():
                a.update(chunk)
    return {n: a.hexdigest() for n, a in algos.items()}


def cmd_questions(_args) -> None:
    import cp_platinum
    qs = cp_platinum.find_forensics()
    if not qs:
        print("No 'Forensics Question' files found on any Desktop (run with sudo to see /root).")
    for f, q, ans in qs:
        print(f"{f}  [{'answered' if ans else 'NOT answered'}]\n   {q}\n")


def cmd_decode(args) -> None:
    text = " ".join(args) if args else sys.stdin.read()
    for name, s in decode_all(text):
        if name.startswith("caesar") and not re.search(r"(?i)\b(the|and|flag|password|is|you)\b", s):
            continue
        print(f"{name:18} {s}")
    print("(caesar shifts only shown when they produce English words; try `decode` on each layer again)")


def cmd_hash(args) -> None:
    for p in args:
        print(p)
        for n, v in file_hashes(p).items():
            print(f"  {n:7} {v}")


def cmd_port(args) -> None:
    port = args[0]
    lines = [l for l in sh(["ss", "-H", "-tulpnaw"]).splitlines() if re.search(rf":{port}\s", l + " ")]
    if not lines:
        print(f"Nothing uses port {port} right now (try sudo).")
    for l in lines:
        print(l)
        for pid in re.findall(r"pid=(\d+)", l):
            exe = ""
            try:
                exe = os.readlink(f"/proc/{pid}/exe")
            except OSError:
                pass
            cmd = (Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")
                   if Path(f"/proc/{pid}/cmdline").exists() else "")
            try:
                user = pwd.getpwuid(os.stat(f"/proc/{pid}").st_uid).pw_name
            except (OSError, KeyError):
                user = "?"
            unit = sh(["ps", "-o", "unit=", "-p", pid]).strip()
            print(f"  pid {pid}  user {user}\n  program: {exe}\n  command: {cmd}\n  systemd unit: {unit or '-'}")
            for w in cmd.split():
                if w.startswith("/") and Path(w).is_file():
                    pkg = sh(["dpkg", "-S", w]).strip()
                    print(f"  file {w}: package {pkg or 'NONE (not installed by apt)'}")


def cmd_file(args) -> None:
    for p in args:
        st = os.lstat(p)
        try:
            owner = pwd.getpwuid(st.st_uid).pw_name
        except KeyError:
            owner = str(st.st_uid)
        try:
            group = grp.getgrgid(st.st_gid).gr_name
        except KeyError:
            group = str(st.st_gid)
        print(f"{p}\n  owner {owner}:{group}  mode {oct(st.st_mode & 0o7777)}  size {st.st_size}")
        for n, t in (("modified", st.st_mtime), ("changed", st.st_ctime), ("accessed", st.st_atime)):
            print(f"  {n:9} {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t))}")
        print(f"  package  {sh(['dpkg', '-S', p]).strip() or 'NONE (not installed by apt)'}")
        print(f"  type     {sh(['file', '-b', p]).strip()}")
        if os.path.isfile(p):
            for n, v in file_hashes(p).items():
                print(f"  {n:7}  {v}")


def cmd_user(args) -> None:
    for name in args:
        try:
            p = pwd.getpwnam(name)
        except KeyError:
            print(f"{name}: no such user")
            continue
        groups = [g.gr_name for g in grp.getgrall() if name in g.gr_mem]
        print(f"{name}: uid {p.pw_uid} gid {p.pw_gid} home {p.pw_dir} shell {p.pw_shell}\n  groups: {', '.join(groups)}")
        print("  " + sh(["chage", "-l", name]).replace("\n", "\n  ").rstrip())
        print("  " + sh(["passwd", "-S", name]).strip())
        print("  last login: " + (sh(["lastlog", "-u", name]).strip().splitlines()[-1:] or ["?"])[0])
        files = sh(["find", "/", "-xdev", "-user", name, "-not", "-path", p.pw_dir + "/*", "-print"], 120).split()
        print(f"  files owned outside home: {len(files)}")
        for f in files[:20]:
            print("    " + f)


def cmd_find(args) -> None:
    print(sh(["find", "/", "-xdev", "-iname", f"*{args[0]}*", "-not", "-path", "/proc/*", "-print"], 300))


def cmd_grep(args) -> None:
    dirs = args[1:] or ["/home", "/etc", "/opt", "/var/www", "/srv", "/root", "/usr/local"]
    print(sh(["grep", "-rIl", "--exclude-dir=.cache", "-e", args[0], *dirs], 300))


def cmd_recent(args) -> None:
    days = args[0] if args else "30"
    out = sh(["find", "/etc", "/home", "/root", "/opt", "/usr/local", "/usr/bin", "/usr/sbin", "/var/www", "/srv",
              "/usr/share", "/tmp", "/var/tmp", "-xdev", "-type", "f", "-mtime", f"-{days}", "-printf",
              "%TY-%Tm-%Td %TH:%TM  %p\n"], 300)
    for l in sorted(out.splitlines()):
        if "/.cache/" not in l:
            print(l)


def cmd_suid(_args) -> None:
    import cp_platinum
    out = sh(["find", "/", "/home", "/tmp", "/opt", "-xdev", "-type", "f", "(", "-perm", "-4000", "-o",
              "-perm", "-2000", ")", "-print"], 300)
    for p in sorted(set(out.split())):
        pkg = sh(["dpkg", "-S", p]).strip()
        flag = "  <-- unusual" if cp_platinum.GTFO_SUID.match(os.path.basename(p)) or not pkg else ""
        print(f"{oct(os.stat(p).st_mode & 0o7777):7} {p}  [{pkg.split(':')[0] if pkg else 'no package'}]{flag}")


COMMANDS = {"questions": cmd_questions, "decode": cmd_decode, "hash": cmd_hash, "port": cmd_port, "file": cmd_file,
            "user": cmd_user, "find": cmd_find, "grep": cmd_grep, "recent": cmd_recent, "suid": cmd_suid}


def main(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help", "help") or argv[0] not in COMMANDS:
        print(__doc__)
        return 0
    need = {"hash": 1, "port": 1, "file": 1, "user": 1, "find": 1, "grep": 1}
    if len(argv) - 1 < need.get(argv[0], 0):
        print(__doc__)
        return 1
    COMMANDS[argv[0]](argv[1:])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
