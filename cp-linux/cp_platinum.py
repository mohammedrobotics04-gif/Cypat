"""Platinum-level checks for the CyberPatriot Linux engine.

Added on top of cp_core.Hardener (both Debian 12 and Mint use them):

  * Service configuration hardening for servers that stay installed
    (vsftpd / proftpd / pure-ftpd, Apache + PHP, nginx, Samba, MySQL/MariaDB,
    PostgreSQL, BIND, Postfix, Dovecot).  Every change is config-tested and
    the service restarted; if the test or the restart fails the original
    files are put back automatically.
  * Deep backdoor / persistence hunting: PAM backdoors, trojaned system
    programs (dpkg --verify), SUID/SGID and capability abuse, SSH keys,
    systemd units / timers / autostart / motd / apt hooks / at jobs not
    installed by any package, web shells, users in root-equivalent groups,
    rootkit kernel modules, programs running from /tmp or deleted files.
  * Extra system hardening: password hashing, world-writable files,
    sensitive file permissions, unused kernel modules, audit rules, sudo
    logging, .rhosts/.netrc files, login-screen user list.
  * Forensics questions: found on the Desktops and shown BEFORE anything
    changes (see also cp_forensics.py for answer helpers).

Every plan_* function only reads. All changes happen inside the closures
that are registered with h.add(...), exactly like cp_core.
"""

from __future__ import annotations

import os
import pwd
import re
import stat
from pathlib import Path

import cp_core as core
from cp_core import (ASK, AUTO, BACKDOOR_RE, BAD_PORTS, PROTECT_RE, C, have, log, read, run, say,
                     set_directive, unit_state)

NEGATIVE_RE = re.compile(r"(?i)\b(no|not|never|disable\w*|disallow\w*|prohibit\w*|forbid\w*|block\w*|deny|"
                         r"denied|remove\w*|unauthori[sz]ed|insecure)\b")


# --------------------------------------------------------------------------
# Pure helpers (tested in tests/test_cp.py)
# --------------------------------------------------------------------------
def readme_allows(text: str, word: str) -> bool:
    """True if some README sentence mentions `word` WITHOUT a negative word
    (e.g. 'allow users to log in only as anonymous')."""
    for sent in re.split(r"(?<=[.!?])\s+|\n", text or ""):
        if re.search(r"(?i)(?<![a-z])" + re.escape(word), sent) and not NEGATIVE_RE.search(sent):
            return True
    return False


def kv_set(text: str, key: str, value: str, sep: str = "=") -> str:
    """key=value files (vsftpd needs NO spaces around '=')."""
    return set_directive(text, key, f"{key}{sep}{value}", r"\s*=")


def apache_no_indexes(text: str) -> str:
    """Remove 'Indexes' / '+Indexes' from every Options line (directory listing off)."""
    def fix(m: re.Match) -> str:
        line = m.group(0)
        indent = re.match(r"^[ \t]*", line).group(0)
        rest = line[len(indent):]
        new = re.sub(r"(?<![-\w])\+?Indexes\b", "", rest)
        new = re.sub(r"[ \t]{2,}", " ", new).rstrip()
        if re.fullmatch(r"(?i)Options", new):
            new = "Options None"
        return indent + new
    return re.sub(r"(?im)^[ \t]*Options[ \t][^\n]*$", fix, text)


def apache_global_fixes(text: str) -> str:
    t = re.sub(r"(?im)^([ \t]*ServerTokens[ \t]+)(?!Prod\b)\S+", r"\1Prod", text)
    t = re.sub(r"(?im)^([ \t]*ServerSignature[ \t]+)(On|EMail)\b", r"\1Off", t)
    t = re.sub(r"(?im)^([ \t]*TraceEnable[ \t]+)(On|extended)\b", r"\1Off", t)
    t = re.sub(r"(?im)^([ \t]*SSLProtocol[ \t]+)(.*)$", lambda m: m.group(1) + _apache_ssl(m.group(2)), t)
    return t


def _apache_ssl(value: str) -> str:
    v = value.strip()
    if re.match(r"(?i)all\b", v):
        for bad in ("-SSLv3", "-TLSv1", "-TLSv1.1"):
            if not re.search(r"(?i)" + re.escape(bad) + r"(?![.\d])", v):
                v += " " + bad
        return re.sub(r"(?i)\s\+(SSLv3|TLSv1|TLSv1\.1)(?![.\d])", "", v)
    return "-all +TLSv1.2 +TLSv1.3"


def nginx_harden(text: str, is_main: bool) -> str:
    t = re.sub(r"(?m)^([ \t]*)#[ \t]*server_tokens[ \t]+off;", r"\1server_tokens off;", text)
    t = re.sub(r"(?m)^([ \t]*server_tokens[ \t]+)on;", r"\1off;", t)
    if is_main and not re.search(r"(?m)^[ \t]*server_tokens[ \t]+off;", t):
        t = re.sub(r"(?m)^([ \t]*http[ \t]*\{[^\n]*)$", r"\1\n\tserver_tokens off;", t, count=1)
    t = re.sub(r"(?m)^([ \t]*autoindex[ \t]+)on;", r"\1off;", t)

    def ssl(m: re.Match) -> str:
        keep = [p for p in m.group(2).split() if p in ("TLSv1.2", "TLSv1.3")]
        return m.group(1) + (" ".join(keep) or "TLSv1.2 TLSv1.3") + ";"
    return re.sub(r"(?m)^([ \t]*ssl_protocols[ \t]+)([^;]*);", ssl, t)


SMB_GLOBAL = {"server min protocol": "SMB2", "smb encrypt": "desired", "ntlm auth": "ntlmv2-only"}
SMB_GLOBAL_NO_GUEST = {"restrict anonymous": "2", "usershare allow guests": "no"}


def smb_harden(text: str, allow_guest: bool) -> str:
    want = dict(SMB_GLOBAL)
    if not allow_guest:
        want.update(SMB_GLOBAL_NO_GUEST)
    out, section, done = [], None, set()

    def flush_global():
        for k, v in want.items():
            if k not in done:
                out.append(f"   {k} = {v}")
                done.add(k)

    for l in text.splitlines():
        h = re.match(r"^\s*\[([^\]]+)\]", l)
        if h:
            if section == "global":
                flush_global()
            section = h.group(1).strip().lower()
            out.append(l)
            continue
        m = re.match(r"^(\s*)([A-Za-z][A-Za-z0-9 _]*?)\s*=\s*(.*)$", l)
        if m and not l.lstrip().startswith(("#", ";")):
            key = " ".join(m.group(2).lower().split())
            if section == "global" and key in want:
                out.append(f"{m.group(1)}{key} = {want[key]}")
                done.add(key)
                continue
            if section != "global" and not allow_guest and key in ("guest ok", "public") \
                    and m.group(3).strip().lower() in ("yes", "true", "1"):
                out.append(f"{m.group(1)}{key} = no")
                continue
        out.append(l)
    if section == "global":
        flush_global()
    elif "global" not in (section or "") and not re.search(r"(?im)^\s*\[global\]", text):
        out.insert(0, "[global]")
        idx = 1
        for k, v in want.items():
            out.insert(idx, f"   {k} = {v}")
            idx += 1
    return "\n".join(out) + "\n"


def pg_hba_no_trust(text: str) -> str:
    out = []
    for l in text.splitlines():
        s = l.strip()
        if s and not s.startswith("#") and re.search(r"(?<!\S)trust(?!\S)", l):
            method = "peer" if s.split()[0] == "local" else "scram-sha-256"
            l = re.sub(r"(?<!\S)trust(?!\S)", method, l)
        out.append(l)
    return "\n".join(out) + "\n"


def bind_options_harden(text: str) -> str:
    m = re.search(r"(?m)^\s*options\s*\{", text)
    if not m:
        return text
    add = []
    if not re.search(r"(?m)^\s*version\s", text):
        add.append('\tversion "none";')
    if not re.search(r"(?m)^\s*allow-transfer\s", text):
        add.append("\tallow-transfer { none; };")
    if not add:
        return text
    return text[:m.end()] + "\n" + "\n".join(add) + text[m.end():]


def parse_dpkg_verify(output: str) -> list[str]:
    """Changed (md5 differs) non-config files from `dpkg --verify`."""
    bad = []
    for l in output.splitlines():
        m = re.match(r"^(\S{9})\s+(c\s+)?(/\S.*)$", l)
        if m and m.group(1)[2] == "5" and not m.group(2):
            bad.append(m.group(3).strip())
    return bad


PAM_BACKDOOR_RE = re.compile(r"^\s*auth\s+(sufficient|\[success=\w+[^\]]*\])\s+pam_permit\.so|pam_exec\.so|"
                             r"^\s*(auth|account|session|password)\s+\S+\s+/(tmp|dev/shm|var/tmp|home)/")


def pam_backdoor_lines(name: str, text: str) -> list[str]:
    hits = []
    for l in text.splitlines():
        if l.lstrip().startswith("#"):
            continue
        if PAM_BACKDOOR_RE.search(l):
            hits.append(l)
        elif re.search(r"^\s*auth\s+sufficient\s+pam_rootok\.so", l) and name not in (
                "su", "su-l", "chfn", "chsh", "runuser", "runuser-l", "polkit-1", "newusers", "chpasswd", "passwd"):
            hits.append(l)
    return hits


WEBSHELL_RE = re.compile(
    r"(?i)\b(eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|create_function)\s*\(\s*"
    r"(@?\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)|base64_decode|gzinflate|gzuncompress|str_rot13|"
    r"stripslashes\s*\(\s*\$_|urldecode\s*\(\s*\$_)|"
    r"\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\(|`\s*\$_(GET|POST|REQUEST)|"
    r"\b(c99shell|r57shell|b374k|weevely|FilesMan|wso\s*shell|phpspy|p0wny)\b|preg_replace\s*\(\s*['\"].*/e['\"]")
WEB_EXT = (".php", ".php3", ".php4", ".php5", ".php7", ".phtml", ".phar", ".inc", ".jsp", ".asp", ".aspx",
           ".cgi", ".pl", ".py", ".sh")

GTFO_SUID = re.compile(r"^(bash|sh|dash|zsh|ksh|csh|tcsh|fish|find|vim?|vim\.\w+|nvim|nano|pico|ed|less|more|most|"
                       r"python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|lua[0-9.]*|php[0-9.]*|node|nodejs|awk|gawk|mawk|nawk|"
                       r"nmap|tar|zip|unzip|cp|mv|rm|ln|env|tee|base64|base32|chmod|chown|chgrp|dd|xxd|od|hexdump|"
                       r"cat|head|tail|cut|sort|uniq|strings|wget|curl|socat|nc|ncat|netcat|nc\.\w+|busybox|gdb|"
                       r"strace|ltrace|tclsh|wish|expect|make|git|docker|taskset|nice|ionice|timeout|stdbuf|xargs|"
                       r"rsync|scp|ssh|sftp|openssl|screen|tmux|run-parts|sed|diff|install|systemctl|journalctl|"
                       r"script|watch|flock|setarch|unshare|nsenter|chroot|capsh|dmesg|ip|cpio|rpm|dpkg|apt|apt-get|"
                       r"man|emacs|jq|bc)$")
SAFE_CAPS_PROGS = re.compile(r"/(ping|ping4|ping6|mtr-packet|arping|traceroute6?\.iputils|gst-ptp-helper|"
                             r"clockdiff|fping|dumpcap|kwin_wayland|gnome-keyring-daemon|newuidmap|newgidmap|"
                             r"systemd-detect-virt|rlogin|rsh|rcp|tracepath)$")
DANGEROUS_CAPS = re.compile(r"cap_(setuid|setgid|dac_override|dac_read_search|sys_admin|sys_ptrace|sys_module|"
                            r"chown|fowner|setfcap|sys_rawio|net_admin)")

KEY_PACKAGES = ("coreutils", "login", "passwd", "sudo", "openssh-server", "openssh-client", "libpam-modules",
                "libpam-modules-bin", "libpam-runtime", "procps", "util-linux", "bash", "dash", "findutils",
                "net-tools", "iproute2", "cron", "lsof", "psmisc", "grep", "sed", "tar", "adduser", "ufw",
                "systemd", "kmod", "shadow", "libc-bin", "debianutils")

BLACKLIST_MODULES = ("cramfs", "freevxfs", "jffs2", "hfs", "hfsplus", "dccp", "sctp", "rds", "tipc")

AUDIT_RULES = """## CyberPatriot audit rules (written by cp-linux)
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers
-w /etc/ssh/sshd_config -p wa -k sshd
-w /etc/pam.d/ -p wa -k pam
-w /etc/crontab -p wa -k cron
-w /etc/cron.d/ -p wa -k cron
-w /var/spool/cron/ -p wa -k cron
-w /etc/systemd/system/ -p wa -k systemd
-w /var/log/faillog -p wa -k logins
-w /var/log/lastlog -p wa -k logins
-w /usr/bin/sudo -p x -k priv
-w /usr/bin/su -p x -k priv
-w /sbin/insmod -p x -k modules
-w /sbin/modprobe -p x -k modules
"""


# --------------------------------------------------------------------------
# Small engine helpers
# --------------------------------------------------------------------------
def isfile(p) -> bool:
    try:
        return Path(p).is_file()
    except OSError:
        return False


def sglob(d, pattern: str = "*") -> list[Path]:
    try:
        return sorted(Path(d).glob(pattern))
    except OSError:
        return []


def owned(h, path: str | Path) -> bool:
    o = h.dpkg_owned()
    s = str(path)
    if s in o:
        return True
    if s.startswith("/usr/") and s[4:] in o:
        return True
    try:
        real = os.path.realpath(s)
        return real in o or (real.startswith("/usr/") and real[4:] in o)
    except OSError:
        return False


def homes(h) -> list[Path]:
    out = [Path("/root")]
    for p in pwd.getpwall():
        d = Path(p.pw_dir)
        if p.pw_uid >= 1000 and str(d).startswith("/home/") and d not in out:
            out.append(d)
    hb = Path("/home")
    if hb.is_dir():
        try:
            for d in hb.iterdir():
                if d.is_dir() and d not in out:
                    out.append(d)
        except OSError:
            pass
    return out


def apply_config(h, changes: dict, test: list[str] | None, units: list[str], label: str,
                 extra_undo=None) -> str:
    """Write files, run the config test, restart running units. Undo everything on any failure."""
    existed = {Path(p): Path(p).exists() for p in changes}
    changed = []
    for p, t in changes.items():
        if h.write(p, t):
            changed.append(Path(p))
    if not changed:
        return f"{label}: already hardened"

    def undo():
        for p in changed:
            if existed[p]:
                h.restore(p)
            else:
                p.unlink(missing_ok=True)
        if extra_undo:
            extra_undo()

    if test:
        cp = run(test, 60)
        if cp.returncode != 0:
            undo()
            raise RuntimeError(f"config test `{' '.join(test)}` failed, originals restored: "
                               + (cp.stdout or "").strip()[-250:])
    restarted = restart_running(units)
    dead = [u for u in restarted if not wait_active(u)]
    if dead:
        undo()
        restart_running(dead, force=True)
        still = [u for u in dead if not wait_active(u)]
        for u in still:
            run(["systemctl", "start", u], 120)
        still = [u for u in still if not wait_active(u)]
        if still:
            core.warn(f"{', '.join(still)} is NOT running even with the original settings - start it by hand NOW "
                      f"(sudo systemctl start {still[0]}; journalctl -u {still[0]})")
        raise RuntimeError(f"{', '.join(dead)} would not start with the new settings - originals restored"
                           + ("" if not still else f"; {', '.join(still)} still down!"))
    return f"{label}: updated {', '.join(p.name for p in changed)}" + (
        f"; restarted {', '.join(restarted)}" if restarted else "")


def wait_active(unit: str, seconds: int = 15) -> bool:
    """Services can take a few seconds to come back after a restart."""
    import time
    end = time.time() + seconds
    while True:
        if unit_state(unit)[0] == "active":
            return True
        if time.time() > end:
            return False
        time.sleep(1)


def restart_running(units: list[str], force: bool = False) -> list[str]:
    done = []
    for u in units:
        if force or unit_state(u)[0] in ("active", "activating", "reloading"):
            run(["systemctl", "restart", u], 120)
            done.append(u)
    return done


def critical_name(h, *names: str) -> bool:
    return any(e[0].split()[0] in names or any(n in e[1].split() for n in names) for e in h.critical_entries)


# --------------------------------------------------------------------------
# 1. Service configuration hardening
# --------------------------------------------------------------------------
def plan_service_configs(h) -> None:
    text = h.r.text or ""

    # ---------------- FTP ----------------
    vs = next((Path(p) for p in ("/etc/vsftpd.conf", "/etc/vsftpd/vsftpd.conf") if Path(p).is_file()), None)
    anon_wanted = readme_allows(text, "anonymous")
    if vs:
        def vsftpd(vs=vs):
            t = read(vs) or ""
            for k, v in (("xferlog_enable", "YES"), ("chroot_local_user", "YES"), ("allow_writeable_chroot", "YES"),
                         ("hide_ids", "YES"), ("ssl_sslv2", "NO"), ("ssl_sslv3", "NO")):
                t = kv_set(t, k, v)
            if not anon_wanted:
                for k in ("anonymous_enable", "anon_upload_enable", "anon_mkdir_write_enable", "anon_other_write_enable"):
                    t = kv_set(t, k, "NO")
            else:
                for k in ("anon_mkdir_write_enable", "anon_other_write_enable"):
                    t = kv_set(t, k, "NO")
            changes = {vs: t}
            fu = Path("/etc/ftpusers")
            ft = read(fu)
            if ft is not None and not re.search(r"(?m)^root\s*$", ft):
                changes[fu] = ft.rstrip("\n") + "\nroot\n"
            return apply_config(h, changes, None, ["vsftpd"], "vsftpd")
        h.add("Service config", AUTO, "vsftpd: " + ("no anonymous login/upload, " if not anon_wanted else "")
              + "users locked in their home folder (chroot), transfer logging, root blocked", vsftpd, order=64)
        if anon_wanted:
            h.you("README talks about ANONYMOUS FTP: anonymous_enable was left alone. Set vsftpd exactly as the "
                  "README says (anonymous_enable / anon_upload_enable / anon_root in " + str(vs) + ").")
        cert, key = "/etc/ssl/certs/ssl-cert-snakeoil.pem", "/etc/ssl/private/ssl-cert-snakeoil.key"
        if Path(cert).exists() and Path(key).exists() and not re.search(r"(?im)^\s*ssl_enable\s*=\s*YES", read(vs) or ""):
            def vsftpd_ssl(vs=vs):
                t = read(vs) or ""
                for k, v in (("ssl_enable", "YES"), ("rsa_cert_file", cert), ("rsa_private_key_file", key),
                             ("force_local_logins_ssl", "YES"), ("force_local_data_ssl", "YES"),
                             ("require_ssl_reuse", "NO"), ("allow_anon_ssl", "NO")):
                    t = kv_set(t, k, v)
                return apply_config(h, {vs: t}, None, ["vsftpd"], "vsftpd TLS")
            h.add("Service config", ASK, "vsftpd: require encryption (FTPS / ssl_enable=YES with the built-in certificate)",
                  vsftpd_ssl, note="Often scored on Platinum images. Plain (unencrypted) FTP clients will stop "
                                   "working for local users; anonymous users are not affected.", order=64)
    pro = Path("/etc/proftpd/proftpd.conf")
    if pro.is_file():
        def proftpd():
            t = read(pro) or ""
            for k, v in (("ServerIdent", "off"), ("DefaultRoot", "~"), ("RootLogin", "off"),
                         ("UseReverseDNS", "off")):
                t = set_directive(t, k, f"{k} {v}")
            if not anon_wanted:
                t = re.sub(r"(?ims)^(\s*<Anonymous\b.*?</Anonymous>)",
                           lambda m: "\n".join("# [cyberpatriot] " + x for x in m.group(1).splitlines()), t)
            return apply_config(h, {pro: t}, ["proftpd", "-t"] if have("proftpd") else None, ["proftpd"], "proftpd")
        h.add("Service config", AUTO, "proftpd: hide version, no root login, users locked in home"
              + ("" if anon_wanted else ", anonymous FTP blocks disabled"), proftpd, order=64)
    if Path("/etc/pure-ftpd/conf").is_dir():
        def pureftpd():
            changes = {Path("/etc/pure-ftpd/conf/ChrootEveryone"): "yes\n",
                       Path("/etc/pure-ftpd/conf/ProhibitDotFilesWrite"): "yes\n"}
            if not anon_wanted:
                changes[Path("/etc/pure-ftpd/conf/NoAnonymous")] = "yes\n"
            return apply_config(h, changes, None, ["pure-ftpd"], "pure-ftpd")
        h.add("Service config", AUTO, "pure-ftpd: " + ("no anonymous login, " if not anon_wanted else "")
              + "users locked in home", pureftpd, order=64)

    # ---------------- Apache + PHP ----------------
    if Path("/etc/apache2/apache2.conf").is_file():
        def apache():
            base = Path("/etc/apache2")
            files = [base / "apache2.conf", *sorted((base / "conf-available").glob("*.conf")),
                     *sorted((base / "sites-available").glob("*")),
                     *[f for f in (base / "sites-enabled").glob("*") if not f.is_symlink()],
                     *[f for f in (base / "conf-enabled").glob("*") if not f.is_symlink()],
                     base / "mods-available/ssl.conf"]
            changes = {}
            for f in files:
                t = read(f)
                if t is None or not f.is_file():
                    continue
                new = apache_global_fixes(apache_no_indexes(t))
                if f.name == "security.conf":
                    for k, v in (("ServerTokens", "Prod"), ("ServerSignature", "Off"), ("TraceEnable", "Off")):
                        new = set_directive(new, k, f"{k} {v}")
                if new != t:
                    changes[f] = new
            ours = base / "conf-available/cyberpatriot-hardening.conf"
            changes[ours] = ("# Written by cp-linux (CyberPatriot)\nServerTokens Prod\nServerSignature Off\n"
                             "TraceEnable Off\nFileETag None\n"
                             "<Directory /var/www/>\n    Options -Indexes\n</Directory>\n"
                             "<DirectoryMatch \"/\\.(git|svn|hg)\">\n    Require all denied\n</DirectoryMatch>\n"
                             "<IfModule mod_headers.c>\n    Header always set X-Frame-Options SAMEORIGIN\n"
                             "    Header always set X-Content-Type-Options nosniff\n"
                             "    Header always set Referrer-Policy strict-origin-when-cross-origin\n</IfModule>\n")
            env = base / "envvars"
            et = read(env)
            if et and re.search(r"(?m)^export APACHE_RUN_(USER|GROUP)=root\s*$", et):
                changes[env] = re.sub(r"(?m)^(export APACHE_RUN_(?:USER|GROUP))=root\s*$", r"\1=www-data", et)
            was = (base / "conf-enabled/cyberpatriot-hardening.conf").exists()
            hdr = (base / "mods-enabled/headers.load").exists()

            def undo():
                if not was:
                    run(["a2disconf", "-q", "cyberpatriot-hardening"], 30)
                if not hdr:
                    run(["a2dismod", "-q", "headers"], 30)
            # enable first (writes happen inside apply_config); a2enconf needs the file, so write it now
            h.write(ours, changes.pop(ours), 0o644)
            run(["a2enconf", "-q", "security"], 30)
            run(["a2enconf", "-q", "cyberpatriot-hardening"], 30)
            run(["a2enmod", "-q", "headers"], 30)

            def full_undo():
                undo()
                ours.unlink(missing_ok=True)
            if changes:
                return apply_config(h, changes, ["apache2ctl", "configtest"], ["apache2"], "apache2",
                                    extra_undo=full_undo)
            return _apache_test_only(h, full_undo)
        h.add("Service config", AUTO, "Apache: hide version (ServerTokens Prod, ServerSignature Off), TraceEnable Off, "
              "no directory listing, old SSL/TLS off, security headers, not running as root", apache, order=65)

        mods = [m for m in ("status", "autoindex", "userdir", "info", "cgi", "cgid", "dav", "dav_fs")
                if (Path("/etc/apache2/mods-enabled") / f"{m}.load").exists()]
        if mods:
            def apache_mods(mods=mods):
                run(["a2dismod", "-f", "-q", *mods], 60)
                cp = run(["apache2ctl", "configtest"], 60)
                if cp.returncode != 0:
                    run(["a2enmod", "-q", *mods], 60)
                    raise RuntimeError("Apache config needs these modules - turned them back on: "
                                       + (cp.stdout or "").strip()[-200:])
                restart_running(["apache2"])
                return "disabled: " + ", ".join(mods)
            h.add("Service config", ASK, "Apache: turn off risky modules " + ", ".join(mods), apache_mods,
                  note="status/info leak server details, autoindex lists folders, userdir serves home folders, "
                       "cgi/dav run or upload files. Checked with configtest; put back if Apache needs them.",
                  order=65)
        h.you("Apache: if time allows, install ModSecurity (libapache2-mod-security2) and set SecRuleEngine On; "
              "check .htaccess files and /var/www for files that should not be public.")

    php_inis = sorted(Path("/etc/php").glob("*/*/php.ini"))
    if php_inis:
        fpm_units = sorted({f.stem for f in Path("/lib/systemd/system").glob("php*-fpm.service")})
        units = ["apache2", *fpm_units]

        def php_safe():
            changes = {}
            for f in php_inis:
                t = read(f) or ""
                for k, v in (("expose_php", "Off"), ("display_errors", "Off"), ("display_startup_errors", "Off"),
                             ("log_errors", "On"), ("allow_url_include", "Off"), ("session.cookie_httponly", "1"),
                             ("session.use_strict_mode", "1"), ("session.use_only_cookies", "1")):
                    t = set_directive(t, k, f"{k} = {v}", r"\s*=")
                changes[f] = t
            return apply_config(h, changes, None, units, "php.ini")
        h.add("Service config", AUTO, "PHP: expose_php Off, display_errors Off, allow_url_include Off, safer sessions "
              f"({len(php_inis)} php.ini file(s))", php_safe, order=66)

        web_inis = [f for f in php_inis if f.parent.name in ("apache2", "fpm", "cgi")]
        if web_inis:
            def php_strict(web_inis=web_inis):
                changes = {}
                for f in web_inis:
                    t = read(f) or ""
                    cur = re.search(r"(?m)^[ \t]*disable_functions[ \t]*=[ \t]*([^\n;]*)", t)
                    funcs = [x.strip() for x in (cur.group(1) if cur else "").split(",") if x.strip()]
                    for fn in ("exec", "passthru", "shell_exec", "system", "proc_open", "popen", "pcntl_exec"):
                        if fn not in funcs:
                            funcs.append(fn)
                    t = set_directive(t, "disable_functions", "disable_functions = " + ",".join(funcs), r"\s*=")
                    t = set_directive(t, "allow_url_fopen", "allow_url_fopen = Off", r"\s*=")
                    changes[f] = t
                return apply_config(h, changes, None, units, "php.ini (web)")
            h.add("Service config", ASK, "PHP (web only): disable_functions exec/system/shell_exec/... and allow_url_fopen Off",
                  php_strict, note="Commonly scored. Could break a web app that runs shell commands or downloads "
                                   "URLs (rare for CyberPatriot sites, e.g. WordPress still works).", order=66)

    # ---------------- nginx ----------------
    if Path("/etc/nginx/nginx.conf").is_file():
        def nginx():
            base = Path("/etc/nginx")
            changes = {}
            for f in [base / "nginx.conf", *sorted((base / "conf.d").glob("*.conf")),
                      *sorted((base / "sites-available").glob("*")),
                      *[f for f in (base / "sites-enabled").glob("*") if not f.is_symlink()]]:
                t = read(f)
                if t is None or not f.is_file():
                    continue
                new = nginx_harden(t, f.name == "nginx.conf")
                if new != t:
                    changes[f] = new
            return apply_config(h, changes, ["nginx", "-t"], ["nginx"], "nginx")
        h.add("Service config", AUTO, "nginx: server_tokens off, autoindex off, only TLS 1.2/1.3", nginx, order=65)

    # ---------------- Samba ----------------
    smb = Path("/etc/samba/smb.conf")
    if smb.is_file():
        guest_ok = readme_allows(text, "guest")

        def samba():
            return apply_config(h, {smb: smb_harden(read(smb) or "", guest_ok)},
                                ["testparm", "-s"] if have("testparm") else None, ["smbd", "nmbd"], "samba")
        h.add("Service config", AUTO, "Samba: SMB1 off (min SMB2), encryption, NTLMv2 only"
              + ("" if guest_ok else ", no guest/anonymous access to shares"), samba, order=67)
        h.you("Samba: check every [share] in /etc/samba/smb.conf against the README (path, read only, valid users) "
              "and that only README users are Samba users (`sudo pdbedit -L`).")

    # ---------------- MySQL / MariaDB ----------------
    mysql_units = [u for u in ("mariadb", "mysql") if Path(f"/lib/systemd/system/{u}.service").exists()
                   or Path(f"/etc/systemd/system/{u}.service").exists()]
    cnf_dir = next((Path(d) for d in ("/etc/mysql/mariadb.conf.d", "/etc/mysql/mysql.conf.d", "/etc/mysql/conf.d")
                    if Path(d).is_dir()), None)
    if cnf_dir and (mysql_units or any(p.startswith(("mysql-server", "mariadb-server")) for p in h.installed)):
        is_maria = any(p.startswith("mariadb-server") for p in h.installed)

        def mysql_cnf():
            body = "# Written by cp-linux (CyberPatriot)\n[mysqld]\nlocal-infile = 0\n"
            if is_maria:
                body += "symbolic-links = 0\n"
            return apply_config(h, {cnf_dir / "zz-cyberpatriot.cnf": body}, None, mysql_units, "MySQL/MariaDB")
        h.add("Service config", AUTO, "MySQL/MariaDB: local-infile off" + (", symbolic links off" if is_maria else ""),
              mysql_cnf, order=68)

        binds = []
        for f in Path("/etc/mysql").rglob("*.cnf"):
            for l in (read(f) or "").splitlines():
                m = re.match(r"^\s*bind[-_]address\s*=\s*(\S+)", l)
                if m:
                    binds.append((f, m.group(1)))
        open_bind = (not binds and not is_maria) or (binds and binds[-1][1] in ("0.0.0.0", "*", "::"))
        if open_bind and not readme_allows(text, "remote"):
            def mysql_local():
                return apply_config(h, {cnf_dir / "zz-cyberpatriot-bind.cnf":
                                        "# Written by cp-linux\n[mysqld]\nbind-address = 127.0.0.1\n"},
                                    None, mysql_units, "MySQL bind-address")
            h.add("Service config", ASK, "MySQL/MariaDB: only accept connections from this computer (bind-address 127.0.0.1)",
                  mysql_local, note="Say NO if the README says other computers use this database.", order=68)

        if h.is_root and have("mysql") and any(unit_state(u)[0] == "active" for u in mysql_units):
            q = run(["mysql", "-N", "-B", "-e",
                     "SELECT CONCAT(QUOTE(User),'@',QUOTE(Host)) FROM mysql.user WHERE User='' OR "
                     "(User='root' AND Host NOT IN ('localhost','127.0.0.1','::1'))"], 30)
            drop = [l.strip() for l in (q.stdout or "").splitlines() if q.returncode == 0 and l.strip()]
            dbs = run(["mysql", "-N", "-B", "-e", "SHOW DATABASES"], 30)
            has_test = q.returncode == 0 and "test" in (dbs.stdout or "").split()
            if drop or has_test:
                def mysql_secure(drop=drop, has_test=has_test):
                    if not any(unit_state(u)[0] == "active" for u in mysql_units):
                        return "skipped: the database server is not running (it was disabled as not critical)"
                    sql = "".join(f"DROP USER {u};" for u in drop)
                    if has_test:
                        sql += "DROP DATABASE IF EXISTS test;DELETE FROM mysql.db WHERE Db='test' OR Db='test\\_%';"
                    sql += "FLUSH PRIVILEGES;"
                    core.must(["mysql", "-e", sql], 60)
                    return f"dropped {len(drop)} account(s)" + (", removed test database" if has_test else "")
                h.add("Service config", ASK, "MySQL/MariaDB: remove anonymous accounts, remote root login and the test database",
                      mysql_secure, details=drop + (["database: test"] if has_test else []),
                      note="Same as mysql_secure_installation.", order=68)
            elif q.returncode != 0:
                h.you("MySQL: could not log in as root to check accounts - run `sudo mysql_secure_installation`.")
        else:
            h.you("MySQL/MariaDB: run `sudo mysql_secure_installation` (no anonymous users, no remote root, no test DB) "
                  "and check database users against the README.")

    # ---------------- PostgreSQL ----------------
    hbas = sorted(Path("/etc/postgresql").glob("*/*/pg_hba.conf"))
    trusty = [f for f in hbas if any(re.search(r"(?<!\S)trust(?!\S)", l) for l in (read(f) or "").splitlines()
                                     if l.strip() and not l.lstrip().startswith("#"))]
    if trusty:
        def pg(trusty=trusty):
            return apply_config(h, {f: pg_hba_no_trust(read(f) or "") for f in trusty}, None, ["postgresql"], "pg_hba")
        h.add("Service config", ASK, "PostgreSQL: replace 'trust' (no password) logins with peer / scram-sha-256",
              pg, details=[str(f) for f in trusty], order=68)
    for f in sorted(Path("/etc/postgresql").glob("*/*/postgresql.conf")):
        t = read(f) or ""
        if re.search(r"(?m)^\s*listen_addresses\s*=\s*'\*'", t):
            h.you(f"PostgreSQL listens on all addresses ({f}); set listen_addresses = 'localhost' unless the README needs remote access.")

    # ---------------- BIND ----------------
    opts = Path("/etc/bind/named.conf.options")
    if opts.is_file() and bind_options_harden(read(opts) or "") != (read(opts) or ""):
        def bind():
            return apply_config(h, {opts: bind_options_harden(read(opts) or "")},
                                ["named-checkconf"] if have("named-checkconf") else None, ["named", "bind9"], "bind9")
        h.add("Service config", ASK, "BIND DNS: hide version and block zone transfers (allow-transfer none)", bind,
              note="Say NO if the README mentions a secondary/slave DNS server.", order=69)
        h.you("BIND: if this is not meant to be a public resolver, set `recursion no;` (or allow-recursion to the LAN).")

    # ---------------- Postfix ----------------
    if Path("/etc/postfix/main.cf").is_file() and have("postconf"):
        def postfix():
            h.backup("/etc/postfix/main.cf")
            for s in ("smtpd_banner = $myhostname ESMTP", "disable_vrfy_command = yes", "smtpd_helo_required = yes"):
                core.must(["postconf", "-e", s], 30)
            if run(["postfix", "check"], 60).returncode != 0:
                h.restore("/etc/postfix/main.cf")
                raise RuntimeError("postfix check failed - main.cf restored")
            run(["systemctl", "reload", "postfix"], 60)
            return "banner hidden, VRFY off, HELO required"
        h.add("Service config", AUTO, "Postfix: hide version banner, VRFY off, require HELO", postfix, order=69)
        mt = read("/etc/postfix/main.cf") or ""
        if re.search(r"(?m)^\s*mynetworks\s*=.*0\.0\.0\.0/0", mt):
            h.you("Postfix mynetworks contains 0.0.0.0/0 (open relay!) - restrict it in /etc/postfix/main.cf.")

    # ---------------- Dovecot ----------------
    auth = Path("/etc/dovecot/conf.d/10-auth.conf")
    if auth.is_file():
        def dovecot():
            t = set_directive(read(auth) or "", "disable_plaintext_auth", "disable_plaintext_auth = yes", r"\s*=")
            return apply_config(h, {auth: t}, ["doveconf", "-n"] if have("doveconf") else None, ["dovecot"], "dovecot")
        h.add("Service config", AUTO, "Dovecot: no plain-text passwords over unencrypted connections", dovecot, order=69)

    # ---------------- other servers: notes ----------------
    for f in (Path("/etc/snmp/snmpd.conf"),):
        t = read(f) or ""
        if re.search(r"(?im)^\s*(rocommunity6?|rwcommunity6?|com2sec)\b.*\b(public|private)\b", t):
            h.you(f"SNMP uses the default community 'public'/'private' in {f}: change it or disable snmpd.")
    if Path("/etc/squid/squid.conf").is_file() and re.search(r"(?m)^\s*http_access\s+allow\s+all", read("/etc/squid/squid.conf") or ""):
        h.you("Squid allows everyone (`http_access allow all`) in /etc/squid/squid.conf.")


def _apache_test_only(h, undo) -> str:
    cp = run(["apache2ctl", "configtest"], 60)
    if cp.returncode != 0:
        undo()
        raise RuntimeError("apache2ctl configtest failed - changes undone: " + (cp.stdout or "").strip()[-200:])
    restart_running(["apache2"])
    return "apache2: hardening config enabled"


# --------------------------------------------------------------------------
# 2. Deep backdoor / persistence hunt
# --------------------------------------------------------------------------
def plan_deep_backdoors(h) -> None:
    for fn in (_pam_backdoors, _trojaned_binaries, _suid_and_caps, _ssh_keys, _persistence, _web_shells,
               _root_groups, _kernel_and_procs):
        try:
            fn(h)
        except Exception as e:  # one broken check must not hide the others
            core.warn(f"check {fn.__name__.strip('_')} failed: {e}")


def _pam_backdoors(h) -> None:
    hits = []
    for f in sorted(Path("/etc/pam.d").glob("*")):
        if f.is_file():
            for l in pam_backdoor_lines(f.name, read(f) or ""):
                hits.append((f, l))
    sec_dirs = [Path("/lib/x86_64-linux-gnu/security"), Path("/usr/lib/x86_64-linux-gnu/security"),
                Path("/lib/security"), Path("/usr/lib/security"), Path("/lib/aarch64-linux-gnu/security")]
    stray = sorted({os.path.realpath(f) for d in sec_dirs if d.is_dir() for f in sglob(d, "*.so") if not owned(h, f)})
    if hits:
        def fix(hits=hits):
            files = {f for f, _ in hits}
            for f in files:
                t = read(f) or ""
                for ff, l in hits:
                    if ff == f:
                        t = t.replace(l, "# [cyberpatriot backdoor] " + l, 1)
                h.write(f, t)
            return f"commented out {len(hits)} PAM line(s)"
        h.add("Backdoors", ASK, f"Disable {len(hits)} PAM backdoor line(s) (log in without a password)", fix,
              details=[f"{f}: {l.strip()}" for f, l in hits],
              note="pam_permit 'sufficient' / pam_exec / modules loaded from odd folders let anyone in. "
                   "Keep a root terminal open until you've tested sudo afterwards.", order=84)
    if stray:
        h.you("PAM module files NOT installed by any package (possible PAM backdoor): " + ", ".join(stray[:10]))


def _trojaned_binaries(h) -> None:
    pkgs = [p for p in KEY_PACKAGES if p in h.installed]
    if not pkgs or not have("dpkg"):
        return
    out = run(["dpkg", "--verify", *pkgs], 180).stdout or ""
    bad = [p for p in parse_dpkg_verify(out) if not PROTECT_RE.search(p)]
    if not bad:
        return
    fix_pkgs = sorted({(run(["dpkg-query", "-S", p], 20).stdout or "").split(":")[0].strip() for p in bad} - {""})

    def reinstall(fix_pkgs=fix_pkgs, bad=bad):
        for p in bad:
            if Path(p).exists():
                h.backup(p)
        h.apt_update()
        core.must(core.APT + ["install", "--reinstall", *fix_pkgs], 1800)
        return "reinstalled " + ", ".join(fix_pkgs)
    h.add("Backdoors", ASK, f"Reinstall {len(fix_pkgs)} package(s) whose programs were modified (trojaned binaries): "
          + ", ".join(fix_pkgs), reinstall, details=bad,
          note="dpkg says these system programs differ from the originals - a classic Platinum backdoor "
               "(fake sudo/passwd/ls/ps). Answer forensics questions about them first.", order=83)


def _suid_and_caps(h) -> None:
    roots = [r for r in ("/", "/usr", "/home", "/var", "/tmp", "/opt", "/srv", "/root") if Path(r).is_dir()]
    out = run(["find", *roots, "-xdev", "-type", "f", "(", "-perm", "-4000", "-o", "-perm", "-2000", ")",
               "-print"], 180).stdout or ""
    gtfo, unknown = [], []
    for p in sorted(set(out.splitlines())):
        if not p.startswith("/") or "find:" in p or PROTECT_RE.search(p):
            continue
        if GTFO_SUID.match(os.path.basename(p)):
            gtfo.append(p)
        elif not owned(h, p) or p.startswith(("/home/", "/tmp/", "/var/tmp/", "/dev/shm/", "/root/")):
            unknown.append(p)

    def stripper(paths):
        def go():
            for p in paths:
                if Path(p).exists():
                    os.chmod(p, Path(p).stat().st_mode & ~(stat.S_ISUID | stat.S_ISGID))
            return "removed SUID/SGID from " + ", ".join(paths)
        return go
    if gtfo:
        h.add("Backdoors", ASK, f"Remove the SUID/SGID bit from {len(gtfo)} shell/editor/interpreter-type program(s)",
              stripper(gtfo), details=gtfo, note="A SUID shell, editor, find, python, ... = instant root for any user. "
                                                 "These are never SUID on a clean system.", order=84)
    if unknown:
        h.add("Backdoors", ASK, f"Remove the SUID/SGID bit from {len(unknown)} program(s) not installed by any package",
              stripper(unknown), details=unknown, default=len(unknown) <= 10,
              note="Planted SUID programs are a classic backdoor. Third-party software (VMware, NoMachine, VS Code) "
                   "also does this - look at the list before saying yes.", order=84)
    if have("getcap"):
        caps = []
        dirs = [r for r in ("/usr/bin", "/usr/sbin", "/usr/local", "/usr/libexec", "/opt", "/srv", "/tmp", "/var/tmp")
                if Path(r).is_dir() and not Path(r).is_symlink()]
        cp = run(["getcap", "-r", *dirs], 180)
        for l in (cp.stdout or "").splitlines():
            m = re.match(r"^(/\S+)\s+(?:=\s*)?(.*)$", l)
            if m and DANGEROUS_CAPS.search(m.group(2)) and not SAFE_CAPS_PROGS.search(m.group(1)):
                caps.append((m.group(1), m.group(2)))
        if caps:
            def uncap(caps=caps):
                for p, _ in caps:
                    run(["setcap", "-r", p], 20)
                return "capabilities removed from " + ", ".join(p for p, _ in caps)
            h.add("Backdoors", ASK, f"Remove dangerous Linux capabilities from {len(caps)} program(s)", uncap,
                  details=[f"{p} {c}" for p, c in caps], note="e.g. python with cap_setuid = root for anyone.", order=84)


def _ssh_keys(h) -> None:
    root_keys = [p for p in (Path("/root/.ssh/authorized_keys"), Path("/root/.ssh/authorized_keys2"))
                 if isfile(p) and (read(p) or "").strip()]
    if root_keys:
        def drop(root_keys=root_keys):
            for p in root_keys:
                h.quarantine(p)
            return "moved root's authorized_keys to quarantine"
        h.add("Backdoors", ASK, "Remove SSH keys that let someone log in as root without a password", drop,
              details=[f"{p}: {len([l for l in (read(p) or '').splitlines() if l.strip() and not l.startswith('#')])} key(s)"
                       for p in root_keys], order=84)
    other = []
    for d in homes(h):
        if d == Path("/root"):
            continue
        for n in ("authorized_keys", "authorized_keys2"):
            p = d / ".ssh" / n
            if isfile(p) and (read(p) or "").strip():
                comments = [l.split()[-1] for l in (read(p) or "").splitlines() if len(l.split()) >= 3]
                other.append(f"{p} ({', '.join(comments[:3]) or 'keys'})")
    if other:
        h.you("SSH keys in user accounts (remove any the README doesn't explain): " + " | ".join(other[:10]))
    akf = re.search(r"(?im)^\s*AuthorizedKeysFile\s+(.*)$", read("/etc/ssh/sshd_config") or "")
    if akf and not re.fullmatch(r"\s*\.ssh/authorized_keys(\s+\.ssh/authorized_keys2)?\s*", akf.group(1)):
        h.you(f"sshd_config uses an unusual AuthorizedKeysFile: {akf.group(1).strip()} - possible backdoor.")


HOT_PATH_RE = re.compile(r"(?<![\w$}~.])/(tmp|dev/shm|var/tmp)/[\w.-]+|(?<![\w$}~.])/(?:[\w-]+/)+\.[\w-]+/[\w.-]+")
HOT_PORT_RE = re.compile(r"[:\s,=(](" + "|".join(str(p) for p in sorted(BAD_PORTS) if p > 1300) + r")\b")


def _hot(text: str) -> bool:
    """Backdoor-like command: netcat/reverse shell, a program in /tmp or a hidden system folder, a backdoor port."""
    return bool(BACKDOOR_RE.search(text) or HOT_PATH_RE.search(text) or HOT_PORT_RE.search(text))


def _persistence(h) -> None:
    hot, review = [], []

    def consider(path: Path, kind: str, cmd_re: str | None = None):
        if not isfile(path) or path.is_symlink() or PROTECT_RE.search(str(path)) or "cyberpatriot" in path.name:
            return
        if owned(h, path):
            return
        t = read(path) or ""
        body = "\n".join(l for l in t.splitlines() if l.strip() and not l.lstrip().startswith("#"))
        if cmd_re:
            body = "\n".join(re.findall(cmd_re, t))
        entry = (path, kind, body.replace("\n", " ; ")[:160])
        (hot if _hot(body) else review).append(entry)

    exec_re = r"(?m)^\s*Exec\w*\s*=\s*(.*)$"
    for d in ("/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system", "/etc/systemd/user",
              "/usr/lib/systemd/user"):
        for f in Path(d).glob("*"):
            if f.suffix in (".service", ".timer", ".socket", ".path"):
                consider(f, "systemd unit", exec_re if f.suffix == ".service" else r"(?m)^\s*(?:On\w+|Unit|Listen\w*)\s*=\s*(.*)$")
    for home in homes(h):
        for f in sglob(home / ".config/systemd/user"):
            consider(f, "user systemd unit", exec_re)
        for f in sglob(home / ".config/autostart", "*.desktop"):
            consider(f, "autostart", r"(?m)^\s*Exec\s*=\s*(.*)$")
    for f in Path("/etc/xdg/autostart").glob("*.desktop"):
        consider(f, "autostart", r"(?m)^\s*Exec\s*=\s*(.*)$")
    for d, kind in (("/etc/update-motd.d", "login message script"), ("/etc/profile.d", "login script"),
                    ("/etc/X11/Xsession.d", "desktop-login script"), ("/etc/init.d", "init script"),
                    ("/etc/cron.d", "cron file"), ("/etc/network/if-up.d", "network-up script"),
                    ("/etc/NetworkManager/dispatcher.d", "network-up script")):
        for f in Path(d).glob("*"):
            consider(f, kind)
    for f in Path("/etc/apt/apt.conf.d").glob("*"):
        if re.search(r"(?i)Invoke|::Pre-|::Post-", read(f) or "") and not owned(h, f):
            consider(f, "apt hook")
    for f in Path("/etc/udev/rules.d").glob("*.rules"):
        if re.search(r"RUN\+?=", read(f) or ""):
            consider(f, "udev rule", r"RUN\+?=\"([^\"]*)\"")
    for f in [*sglob("/var/spool/cron/atjobs"), *sglob("/var/spool/cron/crontabs")]:
        if isfile(f) and not f.name.startswith("."):
            body = [l for l in (read(f) or "").splitlines() if l.strip() and not l.startswith("#")]
            if body:
                (hot if _hot("\n".join(body)) else review).append(
                    (f, "at job" if "atjobs" in str(f) else "user crontab", " ; ".join(body)[-160:]))
    for f in [Path("/etc/rc.local"), *Path("/etc/modules-load.d").glob("*.conf"), *Path("/etc/ld.so.conf.d").glob("*")]:
        if f.is_file() and not owned(h, f) and f.name != "rc.local":
            consider(f, "boot config")

    if hot:
        def kill(hot=hot):
            msgs = []
            for path, kind, _ in hot:
                if kind.endswith("systemd unit"):
                    run(["systemctl", "disable", "--now", path.name], 60)
                if path.exists():
                    h.quarantine(path)
                    msgs.append(str(path))
            run(["systemctl", "daemon-reload"], 30)
            return "quarantined " + ", ".join(msgs)
        h.add("Backdoors", ASK, f"Remove {len(hot)} startup/scheduled item(s) that run backdoor-like commands", kill,
              details=[f"{k}: {p} -> {c}" for p, k, c in hot],
              note="Not installed by any package AND runs netcat/reverse shells/files in /tmp or hidden folders. "
                   "Moved to the quarantine folder (not destroyed).", order=86)
    lib_units = [e for e in review if str(e[0]).startswith(("/lib/systemd/", "/usr/lib/systemd/"))]
    if len(lib_units) > 25:
        review = [e for e in review if e not in lib_units]
        h.you(f"{len(lib_units)} systemd units in /lib/systemd are not listed by dpkg - the package database looks "
              "unreliable on this machine, so they were not listed one by one.")
    if review:
        h.you("Startup/scheduled items NOT installed by any package - open each one (backdoors hide here): "
              + " | ".join(f"{k} {p}" + (f" [{c[:70]}]" if c else "") for p, k, c in review[:15])
              + (f" ... +{len(review) - 15} more" if len(review) > 15 else ""))


def _web_shells(h) -> None:
    roots = [r for r in ("/var/www", "/srv", "/usr/share/nginx", "/opt/lampp/htdocs", "/usr/lib/cgi-bin") if Path(r).is_dir()]
    shells, infos = [], []
    for p in h.walk(roots, 10):
        if not p.name.lower().endswith(WEB_EXT) or p.is_symlink():
            continue
        try:
            if p.stat().st_size > 2_000_000:
                continue
        except OSError:
            continue
        t = read(p) or ""
        if WEBSHELL_RE.search(t):
            shells.append(p)
        elif re.search(r"(?i)\bphpinfo\s*\(\s*\)", t) and len(t) < 400:
            infos.append(p)
    if shells:
        def q(shells=shells):
            for p in shells:
                if p.exists():
                    h.quarantine(p)
            return f"quarantined {len(shells)} file(s)"
        h.add("Backdoors", ASK, f"Remove {len(shells)} web shell(s) (web pages that run commands sent by an attacker)",
              q, details=[str(p) for p in shells], note="Answer forensics questions about them first.", order=86)
    if infos:
        def q2(infos=infos):
            for p in infos:
                if p.exists():
                    h.quarantine(p)
            return f"quarantined {len(infos)} file(s)"
        h.add("Files", ASK, f"Remove {len(infos)} phpinfo() page(s) that leak server details", q2,
              details=[str(p) for p in infos], order=82)


def _root_groups(h) -> None:
    admins = set(h.r.admins) | h.protected_users
    risky = []
    for g, admin_ok in (("root", False), ("shadow", False), ("disk", False), ("nopasswdlogin", False),
                        ("docker", True), ("lxd", True), ("libvirt", True), ("kvm", True)):
        for u in sorted(h.group_members(g)):
            if u == "root" or (admin_ok and u in admins):
                continue
            try:
                if pwd.getpwnam(u).pw_uid == 0:
                    continue        # hidden UID 0 copies are deleted by the Users step
            except KeyError:
                continue
            try:
                if pwd.getpwnam(u).pw_uid < 1000 and g not in ("root", "nopasswdlogin"):
                    continue
            except KeyError:
                continue
            if u in h.protected_users and g not in ("root", "shadow", "disk", "nopasswdlogin"):
                continue
            prim = pwd.getpwnam(u).pw_gid
            risky.append((u, g, prim))
    if risky:
        def fix(risky=risky):
            done, errors = [], []
            for u, g, prim in risky:
                try:
                    gid = core.grp.getgrnam(g).gr_gid
                    pwd.getpwnam(u)
                except KeyError:
                    continue            # user or group is already gone
                try:
                    if prim == gid:
                        core.must(["usermod", "-g", u if _group_exists(u) else "users", u])
                    if u in h.group_members(g):
                        run(["gpasswd", "-d", u, g], 20)
                    done.append(f"{u} from {g}")
                except RuntimeError as e:
                    errors.append(f"{u}: {e}")
            if errors and not done:
                raise RuntimeError("; ".join(errors))
            return "removed " + ", ".join(done) + (f" (problems: {'; '.join(errors)})" if errors else "")
        h.add("Users", ASK, f"Remove {len(risky)} user(s) from dangerous groups (root/shadow/disk/nopasswdlogin/docker/...)",
              fix, details=[f"{u} in group {g}" for u, g, _ in risky],
              note="root/shadow/disk/docker members can read password hashes or become root; nopasswdlogin "
                   "members log in with NO password.", order=16)
    uids = {}
    for p in pwd.getpwall():
        uids.setdefault(p.pw_uid, []).append(p.pw_name)
    dup = [f"UID {u}: {', '.join(n)}" for u, n in uids.items() if len(n) > 1 and u != 0]
    if dup:
        h.you("Accounts sharing the same UID (one is a hidden copy): " + "; ".join(dup))


def _group_exists(name: str) -> bool:
    try:
        core.grp.getgrnam(name)
        return True
    except KeyError:
        return False


def _kernel_and_procs(h) -> None:
    odd_mods = []
    if have("modinfo"):
        for l in (read("/proc/modules") or "").splitlines():
            name = l.split()[0]
            path = (run(["modinfo", "-n", name], 10).stdout or "").strip()
            if path.startswith("/") and not owned(h, path) and "/updates/dkms/" not in path and "/extra/" not in path:
                odd_mods.append(f"{name} ({path})")
    if odd_mods:
        h.you("Loaded kernel modules not installed by any package (possible rootkit): " + ", ".join(odd_mods[:8]))
    weird = []
    for pdir in Path("/proc").glob("[0-9]*"):
        try:
            exe = os.readlink(pdir / "exe")
        except OSError:
            continue
        if exe.endswith(" (deleted)") or re.match(r"^/(tmp|dev/shm|var/tmp)/", exe) or "/." in exe:
            cmd = (read(pdir / "cmdline") or "").replace("\x00", " ").strip()
            if not PROTECT_RE.search(exe + cmd) and not re.search(r"/(memfd:|\.mount_|snap/)", exe):
                weird.append(f"pid {pdir.name}: {exe} {cmd[:60]}")
    if weird:
        h.you("Programs running from /tmp, hidden folders or deleted files (check, then kill): " + " | ".join(weird[:8]))
    hidden = []
    for d in ("/tmp", "/var/tmp", "/dev/shm"):
        for p in h.walk([d], 3):
            if p.is_file() and (os.access(p, os.X_OK) or p.suffix in (".sh", ".py", ".pl", ".elf")) \
                    and not PROTECT_RE.search(str(p)) and "/.X11-unix" not in str(p) and "systemd-private" not in str(p):
                hidden.append(str(p))
    if hidden:
        h.you("Scripts/programs sitting in temp folders: " + ", ".join(hidden[:10]))


# --------------------------------------------------------------------------
# 3. Extra system hardening
# --------------------------------------------------------------------------
def plan_extra_hardening(h) -> None:
    def hashing():
        msgs = []
        t = read("/etc/login.defs") or ""
        m = re.search(r"(?m)^\s*ENCRYPT_METHOD\s+(\S+)", t)
        if not m or m.group(1).upper() not in ("SHA512", "YESCRYPT"):
            h.write("/etc/login.defs", set_directive(t, "ENCRYPT_METHOD", "ENCRYPT_METHOD SHA512"))
            msgs.append("login.defs ENCRYPT_METHOD SHA512")
        cp = Path("/etc/pam.d/common-password")
        pt = read(cp)
        if pt and re.search(r"(?m)^\s*password\s.*pam_unix\.so.*\b(md5|bigcrypt|blowfish|des)\b", pt):
            new = re.sub(r"(?m)^(\s*password\s.*pam_unix\.so.*?)\b(md5|bigcrypt|blowfish|des)\b", r"\1sha512", pt)
            h.write(cp, new)
            msgs.append("pam_unix uses sha512")
        pq = Path("/etc/security/pwquality.conf")
        q = read(pq)
        if q is not None:
            for k, v in (("enforce_for_root", None), ("dictcheck", "1"), ("minclass", "3")):
                q = set_directive(q, k, k if v is None else f"{k} = {v}", r"(\s*=|\s*$)")
            h.write(pq, q)
            msgs.append("pwquality applies to root too")
        return ", ".join(msgs) or "already strong"
    h.add("Password policy", AUTO, "Strong password hashing (SHA512/yescrypt, never MD5) and password rules for root too",
          hashing, order=25)

    def perms2():
        fixes = [("/root", 0o700), ("/etc/security/opasswd", 0o600), ("/etc/hosts", 0o644), ("/etc/hosts.allow", 0o644),
                 ("/etc/hosts.deny", 0o644), ("/etc/fstab", 0o644), ("/etc/login.defs", 0o644),
                 ("/etc/sysctl.conf", 0o644), ("/etc/default/grub", 0o644), ("/etc/ssh", 0o755),
                 ("/var/log/auth.log", 0o640), ("/etc/ssh/ssh_config", 0o644)]
        fixes += [(str(f), 0o600) for f in Path("/etc/ssh").glob("ssh_host_*_key")]
        fixes += [(str(f), 0o644) for f in Path("/etc/ssh").glob("ssh_host_*_key.pub")]
        fixes += [(str(f), 0o644) for f in Path("/etc/pam.d").glob("*") if f.is_file()]
        changed = []
        for path, mode in fixes:
            p = Path(path)
            if p.exists() and not p.is_symlink() and (p.stat().st_mode & 0o7777) != mode:
                if path == "/var/log/auth.log" and (p.stat().st_mode & 0o7777) & ~mode == 0:
                    continue        # already stricter
                os.chmod(p, mode)
                changed.append(path)
        for d in ("/tmp", "/var/tmp", "/dev/shm"):
            p = Path(d)
            if p.is_dir() and (p.stat().st_mode & 0o7777) != 0o1777:
                os.chmod(p, 0o1777)
                changed.append(d)
        for h_ in homes(h):
            s = h_ / ".ssh"
            if s.is_dir() and (s.stat().st_mode & 0o077):
                os.chmod(s, 0o700)
                changed.append(str(s))
        return f"fixed {len(changed)}: " + ", ".join(changed[:12]) if changed else "all correct"
    h.add("Permissions", AUTO, "More permissions: /root 700, SSH host keys 600, PAM files 644, /tmp sticky 1777, "
          "~/.ssh 700", perms2, order=46)

    ww = []
    out = run(["find", "/etc", "/usr", "/boot", "/opt", "/var/www", "/srv", "/root", "-xdev",
               "(", "-type", "f", "-o", "-type", "d", ")", "-perm", "-0002", "!", "-perm", "-1000", "-print"], 120).stdout or ""
    for p in out.splitlines():
        if p.startswith("/") and "find:" not in p and not PROTECT_RE.search(p):
            ww.append(p)
    if ww:
        def unww(ww=ww):
            for p in ww:
                if Path(p).exists() and not Path(p).is_symlink():
                    os.chmod(p, Path(p).stat().st_mode & ~0o002)
            return f"removed world-write from {len(ww)} item(s)"
        h.add("Permissions", ASK, f"Remove 'anyone can write' permission from {len(ww)} system file(s)/folder(s)",
              unww, details=ww, note="World-writable files in /etc, /usr, web folders let any user plant code.", order=47)

    def modules():
        body = "# Written by cp-linux (CyberPatriot): rarely used filesystems/protocols\n" + "".join(
            f"install {m} /bin/false\nblacklist {m}\n" for m in BLACKLIST_MODULES)
        h.write("/etc/modprobe.d/cyberpatriot.conf", body, 0o644)
        return "blocked: " + ", ".join(BLACKLIST_MODULES)
    h.add("Kernel", AUTO, "Block unused kernel modules (cramfs, hfs, dccp, sctp, rds, tipc, ...)", modules, order=45)

    def audit_rules():
        if not Path("/etc/audit").is_dir():
            return "auditd not installed - skipped"
        h.write("/etc/audit/rules.d/cyberpatriot.rules", AUDIT_RULES, 0o640)
        if have("augenrules"):
            run(["augenrules", "--load"], 60)
        return "audit rules for passwd/shadow/sudoers/ssh/pam/cron loaded"
    h.add("System", AUTO, "auditd rules: log changes to accounts, sudoers, SSH, PAM and cron", audit_rules, order=49)

    def sudo_defaults():
        p = Path("/etc/sudoers.d/cyberpatriot-defaults")
        h.write(p, 'Defaults use_pty\nDefaults logfile="/var/log/sudo.log"\nDefaults env_reset\n', 0o440)
        if run(["visudo", "-c"], 30).returncode != 0:
            p.unlink(missing_ok=True)
            raise RuntimeError("visudo -c failed - file removed")
        return "sudo logs to /var/log/sudo.log, env_reset, use_pty"
    h.add("Sudo", AUTO, "sudo: log every command, reset environment, use a pty", sudo_defaults, order=50)

    trust = []
    for d in homes(h):
        for n in (".rhosts", ".shosts", ".netrc"):
            if isfile(d / n):
                trust.append(d / n)
    for f in (Path("/etc/hosts.equiv"), Path("/etc/shosts.equiv")):
        if isfile(f) and (read(f) or "").strip():
            trust.append(f)
    if trust:
        def q(trust=trust):
            for p in trust:
                h.quarantine(p)
            return f"quarantined {len(trust)} file(s)"
        h.add("Files", ASK, f"Remove {len(trust)} .rhosts/.netrc/hosts.equiv file(s) (password-less logins / saved passwords)",
              q, details=[str(p) for p in trust], order=82)

    if Path("/etc/lightdm").is_dir() or Path("/etc/gdm3").is_dir():
        def greeter():
            msgs = []
            if Path("/etc/lightdm").is_dir():
                p = Path("/etc/lightdm/lightdm.conf.d/98-cyberpatriot-greeter.conf")
                h.write(p, "[Seat:*]\ngreeter-hide-users=true\ngreeter-show-manual-login=true\n", 0o644)
                sg = Path("/etc/lightdm/slick-greeter.conf")
                if Path("/usr/sbin/slick-greeter").exists() or sg.exists():
                    t = read(sg) or "[Greeter]\n"
                    if "[Greeter]" not in t:
                        t = "[Greeter]\n" + t
                    t = set_directive(t, "show-hostname", "show-hostname=false", r"\s*=")
                    h.write(sg, t, 0o644)
                msgs.append("LightDM hides the user list")
            if Path("/etc/gdm3").is_dir():
                p = Path("/etc/gdm3/greeter.dconf-defaults")
                t = read(p) or ""
                if "[org/gnome/login-screen]" not in t:
                    t += "\n[org/gnome/login-screen]\n"
                t = re.sub(r"(?m)^#?\s*disable-user-list\s*=.*$", "", t)
                t = t.replace("[org/gnome/login-screen]", "[org/gnome/login-screen]\ndisable-user-list=true", 1)
                h.write(p, t, 0o644)
                run(["dconf", "update"], 30)
                msgs.append("GDM hides the user list")
            return ", ".join(msgs)
        h.add("Desktop", ASK, "Login screen: hide the list of user names (type the name instead)", greeter, default=False,
              note="Scored on some images. Takes effect at the next login screen.", order=48)

    if have("aa-status") and h.is_root:
        st = run(["aa-status"], 30).stdout or ""
        m = re.search(r"(\d+) profiles are in complain mode", st)
        if m and int(m.group(1)) > 0:
            h.you(f"AppArmor: {m.group(1)} profile(s) in complain mode (`sudo aa-status`). Put important ones in "
                  "enforce mode with `sudo aa-enforce /etc/apparmor.d/<profile>` if the README allows.")
    if not re.search(r"(?m)^\s*password_pbkdf2\s", "\n".join(read(f) or "" for f in Path("/etc/grub.d").glob("*"))):
        h.you("Optional: GRUB has no password (grub-mkpasswd-pbkdf2 + /etc/grub.d/40_custom) - only if time allows; "
              "do NOT lock yourself out of booting.")


# --------------------------------------------------------------------------
# 4. Forensics questions
# --------------------------------------------------------------------------
def find_forensics() -> list[tuple[Path, str, bool]]:
    """(file, question text, answered?) for each Forensics Question file on any Desktop."""
    out = []
    desks = [Path("/root/Desktop"), *Path("/home").glob("*/Desktop"), *Path("/home").glob("*/Bureau")]
    for d in desks:
        try:
            files = sorted(d.glob("*"))
        except OSError:
            continue
        for f in files:
            if f.is_file() and re.search(r"(?i)forensic", f.name):
                t = read(f) or ""
                answered = bool(re.search(r"(?im)^\s*ANSWER:\s*\S", t))
                q = []
                for l in t.splitlines():
                    s = l.strip()
                    if not s or s.startswith("#") and not re.match(r"#\s*[A-Za-z]", s):
                        continue
                    if re.match(r"(?i)^ANSWER:", s) or re.match(r"(?i)^(this is a forensics question|forensics question \d+)", s):
                        continue
                    q.append(s.lstrip("# "))
                out.append((f, " ".join(q)[:400], answered))
    return out


def show_forensics(h) -> None:
    qs = find_forensics()
    h.forensics = qs
    if not qs:
        return
    open_q = [q for q in qs if not q[2]]
    core.header(f"Forensics questions ({len(open_q)} unanswered of {len(qs)}) - answer these BEFORE fixing")
    for f, q, ans in qs:
        mark = f"{C.G}answered{C.X}" if ans else f"{C.R}NOT answered{C.X}"
        say(f"  {C.BOLD}{f.name}{C.X} [{mark}]")
        say(f"     {q}")
    say(f"  {C.D}Helper: python3 cp_forensics.py --help  (decode text, hash files, find who owns a port/file){C.X}")
    if open_q:
        h.you(f"{len(open_q)} forensics question(s) are still unanswered: "
              + ", ".join(f.name for f, _, a in qs if not a))


def plan_all_steps(h) -> list[tuple[str, object]]:
    return [("service configs", lambda: plan_service_configs(h)),
            ("deep backdoors", lambda: plan_deep_backdoors(h)),
            ("extra hardening", lambda: plan_extra_hardening(h))]


__all__ = ["plan_all_steps", "show_forensics", "find_forensics", "readme_allows", "apache_no_indexes",
           "apache_global_fixes", "nginx_harden", "smb_harden", "pg_hba_no_trust", "bind_options_harden",
           "parse_dpkg_verify", "pam_backdoor_lines", "WEBSHELL_RE", "log"]
