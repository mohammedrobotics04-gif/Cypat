#!/usr/bin/env python3
"""CyberPatriot Linux hardening engine (Debian 12, Linux Mint 21 / 22).

How it works
------------
1. Reads the README (Desktop shortcut, URL or saved file) and shows what it found.
   You confirm the user lists ONCE. Everything else is built from that.
2. Inspects the machine (read-only) and builds a list of fixes, each with a tier:
     AUTO  - safe, well-known scoring fixes. Done without asking.
     ASK   - could cost points if the README means something unusual.
             ALL of these questions are asked together, up front.
     YOU   - things a script can't decide. Printed as your to-do list at the end.
3. Runs every AUTO fix and every ASK fix you said yes to, then prints a summary.

Never touched: the CCS / CyberPatriot scoring client, the time zone/date/time,
README-critical services, README-required software, your own account's
password or sudo rights, the auto-login account's password, README passwords.

Run  `sudo python3 debian12.py --plan`  (or mint.py) first to see everything
it would do without changing anything.
"""

from __future__ import annotations

import argparse
import getpass
import grp
import json
import os
import pwd
import re
import secrets
import shutil
import string
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cp_readme  # noqa: E402

VERSION = "1.1"
PROTECT_RE = re.compile(r"(?i)\bccs|ccs[-_ ]?client|cyberpatriot|scoring|/opt/aeacus")
GENERIC_WORDS = {"web", "http", "https", "file", "sharing", "database", "sql", "mail", "smtp", "dns", "remote",
                 "desktop", "print", "printing", "printer", "proxy", "ftp", "server"}
ADMIN_GROUPS = ("sudo", "admin", "wheel")

# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------
class C:
    R = G = Y = B = M = D = BOLD = X = ""

    @classmethod
    def enable(cls) -> None:
        cls.R, cls.G, cls.Y, cls.B, cls.M = "\033[31m", "\033[32m", "\033[33m", "\033[36m", "\033[35m"
        cls.D, cls.BOLD, cls.X = "\033[2m", "\033[1m", "\033[0m"


LOG_LINES: list[str] = []


def log(msg: str) -> None:
    LOG_LINES.append(f"{datetime.now():%H:%M:%S} {msg}")


def say(msg: str = "") -> None:
    print(msg, flush=True)
    log(re.sub(r"\033\[[0-9;]*m", "", msg))


def header(title: str) -> None:
    say(f"\n{C.BOLD}{C.B}{'=' * 72}\n {title}\n{'=' * 72}{C.X}")


def warn(msg: str) -> None:
    say(f"{C.Y}  ! {msg}{C.X}")


# --------------------------------------------------------------------------
# Running commands
# --------------------------------------------------------------------------
ENV = dict(os.environ)
ENV.update(LC_ALL="C", DEBIAN_FRONTEND="noninteractive", NEEDRESTART_MODE="a",
           PATH=ENV.get("PATH", "") + ":/usr/local/sbin:/usr/sbin:/sbin:/usr/bin:/bin")


def run(args: list[str], timeout: int = 120, input_text: str | None = None) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(args, input=input_text, text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=timeout, env=ENV)
    except FileNotFoundError:
        return subprocess.CompletedProcess(args, 127, f"{args[0]}: command not found")
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args, 124, f"{args[0]}: timed out after {timeout}s")


def run_live(args: list[str], timeout: int = 3600) -> int:
    """Run with output shown on screen (for long apt jobs)."""
    log("$ " + " ".join(args))
    try:
        return subprocess.run(args, env=ENV, timeout=timeout, stdin=subprocess.DEVNULL).returncode
    except FileNotFoundError:
        return 127
    except subprocess.TimeoutExpired:
        return 124


def must(args: list[str], timeout: int = 120, input_text: str | None = None) -> str:
    cp = run(args, timeout, input_text)
    log(f"$ {' '.join(args)} -> {cp.returncode}")
    if cp.returncode != 0:
        raise RuntimeError(f"`{' '.join(args)}` failed: {(cp.stdout or '').strip()[-300:]}")
    return cp.stdout or ""


def have(cmd: str) -> bool:
    return shutil.which(cmd, path=ENV["PATH"]) is not None


def read(path: str | Path) -> str | None:
    try:
        return Path(path).read_text(errors="replace")
    except (OSError, UnicodeError):
        return None


APT = ["apt-get", "-y", "-q", "-o", "DPkg::Lock::Timeout=180",
       "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"]


def pkg_installed(name: str) -> bool:
    cp = run(["dpkg-query", "-W", "-f=${Status}", name], 20)
    return cp.returncode == 0 and "ok installed" in (cp.stdout or "")


def installed_packages() -> list[str]:
    cp = run(["dpkg-query", "-W", "-f=${Package} ${Status}\n"], 60)
    return sorted({l.split()[0].split(":")[0] for l in (cp.stdout or "").splitlines()
                   if l.endswith("ok installed")})


def unit_exists(unit: str) -> bool:
    return run(["systemctl", "cat", unit], 15).returncode == 0


def unit_state(unit: str) -> tuple[str, str]:
    a = (run(["systemctl", "is-active", unit], 15).stdout or "").strip()
    e = (run(["systemctl", "is-enabled", unit], 15).stdout or "").strip()
    return a, e


# --------------------------------------------------------------------------
# Config-file helpers (pure functions, easy to test)
# --------------------------------------------------------------------------
def set_directive(text: str, key: str, line: str, sep_re: str = r"\s+") -> str:
    """Make `line` the only active setting for `key`. Others are commented out."""
    pat = re.compile(r"^\s*" + re.escape(key) + sep_re + r".*$", re.I)
    out, done = [], False
    for l in text.splitlines():
        if pat.match(l) and not l.lstrip().startswith("#"):
            if not done:
                out.append(line)
                done = True
            else:
                out.append("# [cyberpatriot] " + l)
        else:
            out.append(l)
    if not done:
        if out and out[-1].strip():
            out.append("")
        out.append(line)
    return "\n".join(out) + "\n"


def pam_set_options(line: str, opts: dict[str, str | None], remove: tuple[str, ...] = ()) -> str:
    """Add/raise options on one PAM line. opts value None means a flag."""
    for r in remove:
        line = re.sub(r"(?<=\s)" + re.escape(r) + r"(?=\s|$)", "", line)
    for k, v in opts.items():
        if v is None:
            if not re.search(r"(?<=\s)" + re.escape(k) + r"(?=\s|$)", line):
                line = line.rstrip() + " " + k
            continue
        m = re.search(r"(?<=\s)" + re.escape(k) + r"=(\d+)", line)
        if m:
            if v.isdigit() and int(m.group(1)) >= int(v):
                continue
            line = line[:m.start()] + f"{k}={v}" + line[m.end():]
        else:
            line = line.rstrip() + f" {k}={v}"
    return re.sub(r"[ \t]+$", "", re.sub(r"(\S)[ ]{2,}(?=\S)", r"\1 ", line))


def edit_pam_lines(text: str, kind: str, module: str, opts: dict[str, str | None],
                   remove: tuple[str, ...] = ()) -> str:
    out = []
    for l in text.splitlines():
        if not l.lstrip().startswith("#") and re.match(r"^\s*" + kind + r"\s", l) and module in l:
            l = pam_set_options(l, opts, remove)
        out.append(l)
    return "\n".join(out) + "\n"


SSH_SETTINGS = {
    "PermitRootLogin": "no",
    "PermitEmptyPasswords": "no",
    "X11Forwarding": "no",
    "MaxAuthTries": "4",
    "LoginGraceTime": "60",
    "IgnoreRhosts": "yes",
    "HostbasedAuthentication": "no",
    "PermitUserEnvironment": "no",
    "ClientAliveInterval": "300",
    "ClientAliveCountMax": "3",
    "UsePAM": "yes",
}


def ssh_harden_text(text: str, is_main: bool) -> str:
    keys = {k.lower() for k in SSH_SETTINGS}
    out = []
    for l in text.splitlines():
        m = re.match(r"^\s*([A-Za-z0-9]+)\s", l)
        if m and m.group(1).lower() in keys and not l.lstrip().startswith("#"):
            out.append("# [cyberpatriot] " + l.strip())
        else:
            out.append(l)
    body = "\n".join(out)
    if is_main:
        body = re.sub(r"(?s)# BEGIN cyberpatriot.*?# END cyberpatriot\n?", "", body)
        block = "# BEGIN cyberpatriot (first value wins in sshd, so these are at the top)\n"
        block += "".join(f"{k} {v}\n" for k, v in SSH_SETTINGS.items()) + "# END cyberpatriot\n"
        body = block + body
    return body.rstrip("\n") + "\n"


SYSCTL = {
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.tcp_rfc1337": "1",
    "net.ipv4.conf.all.rp_filter": "1",
    "net.ipv4.conf.default.rp_filter": "1",
    "net.ipv4.conf.all.accept_redirects": "0",
    "net.ipv4.conf.default.accept_redirects": "0",
    "net.ipv4.conf.all.secure_redirects": "0",
    "net.ipv4.conf.default.secure_redirects": "0",
    "net.ipv4.conf.all.send_redirects": "0",
    "net.ipv4.conf.default.send_redirects": "0",
    "net.ipv4.conf.all.accept_source_route": "0",
    "net.ipv4.conf.default.accept_source_route": "0",
    "net.ipv4.conf.all.log_martians": "1",
    "net.ipv4.conf.default.log_martians": "1",
    "net.ipv4.icmp_echo_ignore_broadcasts": "1",
    "net.ipv4.icmp_ignore_bogus_error_responses": "1",
    "net.ipv6.conf.all.accept_redirects": "0",
    "net.ipv6.conf.default.accept_redirects": "0",
    "net.ipv6.conf.all.accept_source_route": "0",
    "net.ipv6.conf.default.accept_source_route": "0",
    "net.ipv6.conf.all.accept_ra": "0",
    "net.ipv6.conf.default.accept_ra": "0",
    "kernel.randomize_va_space": "2",
    "kernel.kptr_restrict": "2",
    "kernel.dmesg_restrict": "1",
    "kernel.yama.ptrace_scope": "1",
    "kernel.sysrq": "0",
    "kernel.unprivileged_bpf_disabled": "1",
    "net.core.bpf_jit_harden": "2",
    "fs.suid_dumpable": "0",
    "fs.protected_hardlinks": "1",
    "fs.protected_symlinks": "1",
    "fs.protected_fifos": "2",
    "fs.protected_regular": "2",
}
SYSCTL_FORWARD = {"net.ipv4.ip_forward": "0", "net.ipv6.conf.all.forwarding": "0"}

# keywords | packages | units | ports | kind
#   bad: remove unless README needs it.  situational: ask.  careful: SSH.
SERVICE_CATALOG = [
    ("telnet telnetd", "telnetd inetutils-telnetd telnetd-ssl", "inetd", "23/tcp", "bad"),
    ("rsh rlogin rexec", "rsh-server rsh-redone-server", "", "", "bad"),
    ("talk talkd", "talkd inetutils-talkd", "", "", "bad"),
    ("nis ypbind", "nis", "ypbind ypserv", "", "bad"),
    ("tftp tftpd", "tftpd-hpa atftpd tftpd", "tftpd-hpa atftpd", "69/udp", "bad"),
    ("inetd xinetd", "xinetd openbsd-inetd inetutils-inetd", "xinetd openbsd-inetd inetutils-inetd", "", "bad"),
    ("ftp vsftpd vsftp", "vsftpd", "vsftpd", "21/tcp", "situational"),
    ("ftp proftpd", "proftpd-basic proftpd-core proftpd", "proftpd", "21/tcp", "situational"),
    ("ftp pure-ftpd pureftpd", "pure-ftpd pure-ftpd-common", "pure-ftpd", "21/tcp", "situational"),
    ("ssh sshd openssh openssh-server", "openssh-server", "ssh", "22/tcp", "careful"),
    ("apache apache2 httpd web http https wordpress php", "apache2", "apache2", "80/tcp 443/tcp", "situational"),
    ("nginx web http https", "nginx nginx-core nginx-full nginx-light", "nginx", "80/tcp 443/tcp", "situational"),
    ("lighttpd web http", "lighttpd", "lighttpd", "80/tcp 443/tcp", "situational"),
    ("mysql mariadb database sql", "mysql-server mariadb-server", "mysql mariadb", "3306/tcp", "situational"),
    ("postgresql postgres database sql", "postgresql", "postgresql", "5432/tcp", "situational"),
    ("samba smb smbd cifs file sharing", "samba", "smbd nmbd samba-ad-dc", "139/tcp 445/tcp", "situational"),
    ("nfs nfs-server", "nfs-kernel-server", "nfs-server", "2049/tcp", "situational"),
    ("rpcbind portmap nfs", "rpcbind", "rpcbind rpcbind.socket", "111", "situational"),
    ("dns bind bind9 named", "bind9", "named bind9", "53", "situational"),
    ("dnsmasq dns dhcp", "dnsmasq", "dnsmasq", "53 67/udp", "situational"),
    ("dhcp isc-dhcp-server", "isc-dhcp-server", "isc-dhcp-server", "67/udp", "situational"),
    ("mail smtp postfix", "postfix", "postfix", "25/tcp", "situational"),
    ("mail smtp exim exim4", "exim4-daemon-light exim4-daemon-heavy", "exim4", "25/tcp", "situational"),
    ("mail smtp sendmail", "sendmail-bin", "sendmail", "25/tcp", "situational"),
    ("mail imap pop3 dovecot", "dovecot-core", "dovecot", "110/tcp 143/tcp 993/tcp 995/tcp", "situational"),
    ("snmp snmpd", "snmpd", "snmpd", "161/udp", "situational"),
    ("cups print printing printer", "cups cups-daemon", "cups cups.socket cups.path", "631/tcp", "situational"),
    ("cups-browsed print printing printer", "cups-browsed", "cups-browsed", "", "situational"),
    ("avahi mdns zeroconf bonjour", "avahi-daemon", "avahi-daemon avahi-daemon.socket", "", "situational"),
    ("vnc x11vnc remote desktop", "x11vnc", "x11vnc", "5900/tcp", "situational"),
    ("vnc vino remote desktop", "vino", "vino-server", "", "situational"),
    ("rdp xrdp remote desktop", "xrdp", "xrdp xrdp-sesman", "3389/tcp", "situational"),
    ("squid proxy", "squid", "squid", "3128/tcp", "situational"),
    ("ldap slapd openldap", "slapd", "slapd", "389/tcp 636/tcp", "situational"),
    ("memcached", "memcached", "memcached", "11211/tcp", "situational"),
    ("redis", "redis-server", "redis-server", "6379/tcp", "situational"),
    ("irc ircd", "inspircd ngircd ircd-hybrid", "inspircd ngircd ircd-hybrid", "6667/tcp", "situational"),
]

RE_HACKING = re.compile(r"^(john|john-data|hydra|hydra-gtk|aircrack-ng|ophcrack|ophcrack-cli|hashcat|nikto|sqlmap|"
    r"wireshark|wireshark-qt|wireshark-gtk|wireshark-common|tshark|ettercap-common|ettercap-graphical|ettercap-text-only|"
    r"kismet|dsniff|metasploit-framework|armitage|nmap|zenmap|ncat|medusa|ncrack|crunch|fcrackzip|pdfcrack|rarcrack|"
    r"reaver|bully|wifite|bettercap|responder|yersinia|netsniff-ng|masscan|zmap|hping3|crackmapexec|enum4linux|smbmap|"
    r"nbtscan|gobuster|dirb|dirbuster|wfuzz|ffuf|beef-xss|maltego|recon-ng|theharvester|weevely|chntpw|samdump2|"
    r"bloodhound|impacket-scripts|netcat-traditional|netcat|cryptcat|cewl|macchanger|proxychains|proxychains4|"
    r"mitmproxy|sslstrip|driftnet|thc-ipv6|burpsuite|zaproxy|airgeddon|pixiewps|mdk3|mdk4|cowpatty|asleap|sipcrack|"
    r"patator|brutespray|dnsenum|dnsrecon|fierce|wpscan|joomscan|commix|routersploit|exploitdb|doona|xprobe|xprobe2|"
    r"unicornscan|p0f|netdiscover|sucrack|rainbowcrack|pompem|amap|ike-scan|nast|wapiti|skipfish|"
    r"pyrdp|ophcrack-data|knocker|apktool|dirsearch|feroxbuster|evil-winrm|powershell-empire|"
    r"starkiller|sherlock|spiderfoot|hashid|hash-identifier|freeciv-server)$")
RE_GAMES = re.compile(r"^(aisleriot|gnome-mines|gnome-sudoku|gnome-mahjongg|gnome-chess|gnome-robots|gnome-tetravex|"
    r"gnome-nibbles|gnome-klotski|gnome-taquin|gnome-games|gnome-2048|four-in-a-row|five-or-more|hitori|iagno|lightsoff|"
    r"quadrapassel|swell-foop|tali|sgt-puzzles|minetest|minetest-server|luanti|supertux|supertuxkart|0ad|freeciv|"
    r"freeciv-client-gtk3|freeciv-client-gtk4|freeciv-client-sdl|freeciv-server|freeciv-data|wesnoth|wesnoth-core|"
    r"openttd|frozen-bubble|pingus|neverball|neverputt|extremetuxracer|xonotic|armagetronad|chromium-bsu|freedoom|"
    r"prboom-plus|openarena|nethack-console|nethack-x11|bsdgames|pacman4console|ninvaders|moon-buggy|steam|"
    r"steam-installer|steam-launcher|lutris|playonlinux|mahjongg|kpat|ksudoku|kmines|kmahjongg|knights|pychess|"
    r"gnuchess|xboard|warzone2100|alien-arena|assaultcube|teeworlds|hedgewars|scummvm|dosbox|mame|retroarch|"
    r"snes9x-gtk|fceux|dolphin-emu|pcsx2|openra|redeclipse|sauerbraten|kobodeluxe|xmoto|tuxmath|gbrainy|"
    r"endless-sky|pinball|xpat2|lbreakout2|lincity-ng|maelstrom|nexuiz|tremulous|urbanterror|gweled|pysolfc)$")
RE_P2P = re.compile(r"^(transmission|transmission-gtk|transmission-qt|transmission-cli|transmission-common|"
    r"transmission-daemon|deluge|deluged|deluge-gtk|deluge-web|qbittorrent|qbittorrent-nox|ktorrent|vuze|frostwire|"
    r"rtorrent|amule|amule-daemon|nicotine|gtk-gnutella|bittornado|tixati|fragments|biglybt|limewire)$")
RE_REMOTE = re.compile(r"^(teamviewer|anydesk|rustdesk|x11vnc|tightvncserver|tigervnc-standalone-server|"
    r"tigervnc-scraping-server|vino|xrdp|realvnc-vnc-server|nomachine)$")
RE_REVIEW = re.compile(r"^(netcat-openbsd|tcpdump|socat|telnet|ftp|tnftp|tor|torbrowser-launcher|aria2|hexchat|irssi|"
    r"weechat|pidgin|remmina|rdesktop|freerdp2-x11|nfs-common|smbclient|minidlna|icecast2|vlc|rhythmbox|"
    r"clementine|audacious)$")
PROTECTED_PKG_RE = re.compile(r"^(ubuntu-desktop.*|ubuntu-standard|ubuntu-minimal|mint-meta-.*|mintsystem|mintupdate|"
    r"cinnamon|cinnamon-core|cinnamon-desktop-environment|mate-desktop-environment.*|xfce4|gnome-shell|gnome-core|"
    r"task-.*|xorg|xserver-xorg|xserver-xorg-core|linux-image-.*|linux-generic.*|systemd|systemd-sysv|sudo|apt|dpkg|"
    r"network-manager|openssh-server|openssh-client|libc6|bash|coreutils|login|passwd|gdm3|lightdm|"
    r"lightdm-.*greeter|slick-greeter|ufw|chromium|chromium-common|firefox|firefox-esr|python3|python3-minimal|"
    r"init|libpam-modules|libpam-runtime|base-files|nemo|caja|nautilus|thunar)$")

MEDIA_EXT = (".mp3", ".ogg", ".oga", ".wav", ".flac", ".aac", ".m4a", ".wma", ".opus", ".aiff", ".mid", ".midi",
             ".mp4", ".m4v", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm", ".mpg", ".mpeg", ".3gp", ".vob")
TOOL_NAME_RE = re.compile(r"(?i)(?<![a-z])(nmap|john|hydra|metasploit|msfconsole|msfvenom|mimikatz|pyrdp|backdoor|rootkit|"
    r"keylog|exploit|payload|reverse.?shell|netcat|ncat|hashcat|aircrack|sqlmap|nikto|burp|wireshark|ettercap|ophcrack|"
    r"responder|impacket|linpeas|pspy|chisel|xmrig|miner|cracker|crack(?!lib)|sniff|bruteforce|brute)")
TOOL_EXT = (".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".7z", ".rar", ".deb", ".exe", ".py", ".sh", ".pl",
            ".rb", ".jar", ".appimage", ".elf", ".bin", ".run", ".php")
BACKDOOR_RE = re.compile(r"(?i)\bnc(\.traditional|\.openbsd)?\b.*-[a-z]*[el]|\bnetcat\b|\bncat\b|\bsocat\b|/dev/tcp/|"
    r"/dev/udp/|\bbash\s+-i\b|\bsh\s+-i\b|mkfifo|python[0-9.]*\s+-c.*socket|perl\s+-e.*socket|"
    r"(curl|wget)\s[^|]*\|\s*(ba|z)?sh|base64\s+-d.*\|\s*(ba)?sh|nc\.traditional")
BAD_PORTS = {1337, 4444, 4445, 5555, 6666, 7777, 9999, 12345, 31337, 54321, 1234}


# --------------------------------------------------------------------------
# OS profiles
# --------------------------------------------------------------------------
@dataclass
class Profile:
    key: str
    label: str
    os_ids: tuple[str, ...]
    versions: tuple[str, ...]


PROFILES = {
    "debian12": Profile("debian12", "Debian 12", ("debian",), ("12",)),
    "mint": Profile("mint", "Linux Mint 21 / 22", ("linuxmint",), ("21", "22")),
}


def os_release() -> dict[str, str]:
    info = {}
    for line in (read("/etc/os-release") or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            info[k] = v.strip().strip('"')
    return info


# --------------------------------------------------------------------------
# Action model
# --------------------------------------------------------------------------
AUTO, ASK = "AUTO", "ASK"


@dataclass
class Action:
    section: str
    tier: str
    title: str
    func: Callable[[], str | None]
    details: list[str] = field(default_factory=list)
    default: bool = True
    note: str = ""
    order: int = 50
    approved: bool = False
    status: str = "PLANNED"
    message: str = ""


# --------------------------------------------------------------------------
# The engine
# --------------------------------------------------------------------------
class Hardener:
    def __init__(self, args: argparse.Namespace, profile: Profile, readme: cp_readme.Readme):
        self.args = args
        self.profile = profile
        self.r = readme
        self.plan_only = args.plan
        self.is_root = os.geteuid() == 0
        self.actions: list[Action] = []
        self.todo: list[str] = []
        self.stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        self.backup_dir = Path("/var/backups/cyberpatriot") / self.stamp
        self.apt_updated = False
        self.team_password: str | None = None
        self.generated_password = False
        self.osr = os_release()
        real = os.environ.get("SUDO_USER") or os.environ.get("USER") or ""
        self.operator = real if real and real != "root" else (readme.you or "")
        self.autologin = self.detect_autologin()
        self.logged_in = {l.split()[0] for l in (run(["who"], 10).stdout or "").splitlines() if l.strip()}
        self.protected_users = {u for u in {self.operator, readme.you, "root", *self.autologin, *self.logged_in} if u}
        self.installed = installed_packages() if have("dpkg-query") else []
        self.critical_entries = self.match_critical()
        self.removed_services: set[str] = set()

    # ---------------- small helpers ----------------
    def add(self, section, tier, title, func, details=None, default=True, note="", order=50):
        self.actions.append(Action(section, tier, title, func, list(details or []), default, note, order))

    def you(self, msg: str) -> None:
        self.todo.append(msg)

    def backup(self, path: str | Path) -> None:
        p = Path(path)
        dest = self.backup_dir / "files" / str(p).lstrip("/")
        if dest.exists() or not p.exists():
            return
        dest.parent.mkdir(parents=True, exist_ok=True)
        if p.is_dir():
            shutil.copytree(p, dest, symlinks=True)
        else:
            shutil.copy2(p, dest, follow_symlinks=False)

    def restore(self, path: str | Path) -> None:
        p = Path(path)
        src = self.backup_dir / "files" / str(p).lstrip("/")
        if src.exists():
            shutil.copy2(src, p)

    def write(self, path: str | Path, content: str, mode: int | None = None) -> bool:
        """Write a file (backed up first). Returns False if nothing changed."""
        p = Path(path)
        old = read(p)
        if old == content:
            return False
        self.backup(p)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(f".{p.name}.cp-tmp")
        tmp.write_text(content)
        if p.exists():
            st = p.stat()
            os.chmod(tmp, st.st_mode & 0o7777)
            os.chown(tmp, st.st_uid, st.st_gid)
        if mode is not None:
            os.chmod(tmp, mode)
        os.replace(tmp, p)
        log(f"wrote {p}")
        return True

    def quarantine(self, path: str | Path) -> Path:
        p = Path(path)
        dest = self.backup_dir / "quarantine" / str(p).lstrip("/")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(p), str(dest))
        log(f"quarantined {p} -> {dest}")
        return dest

    def apt_update(self) -> None:
        if self.apt_updated:
            return
        say("    running apt-get update ...")
        cp = run(["apt-get", "-q", "-o", "DPkg::Lock::Timeout=180", "update"], 600)
        self.apt_updated = True
        if cp.returncode != 0:
            last = (cp.stdout or "").strip().splitlines()[-1:]
            warn("apt-get update had errors (check the software sources / internet): " + (last[0] if last else ""))

    def apt_install(self, pkgs: list[str]) -> str:
        missing = [p for p in pkgs if not pkg_installed(p)]
        if not missing:
            return "already installed"
        self.apt_update()
        must(APT + ["install", *missing], 1200)
        return "installed " + " ".join(missing)

    def human_users(self) -> list[pwd.struct_passwd]:
        defs = read("/etc/login.defs") or ""
        lo = re.search(r"(?m)^\s*UID_MIN\s+(\d+)", defs)
        hi = re.search(r"(?m)^\s*UID_MAX\s+(\d+)", defs)
        uid_min = int(lo.group(1)) if lo else 1000
        uid_max = int(hi.group(1)) if hi else 60000
        return [p for p in pwd.getpwall() if uid_min <= p.pw_uid <= uid_max and p.pw_name != "nobody"]

    def group_members(self, name: str) -> set[str]:
        try:
            g = grp.getgrnam(name)
        except KeyError:
            return set()
        members = set(g.gr_mem)
        members.update(p.pw_name for p in pwd.getpwall() if p.pw_gid == g.gr_gid)
        return members

    def shadow(self) -> dict[str, list[str]]:
        out = {}
        for line in (read("/etc/shadow") or "").splitlines():
            f = line.split(":")
            if len(f) >= 9:
                out[f[0]] = f
        return out

    def detect_autologin(self) -> set[str]:
        found = set()
        files = [Path("/etc/lightdm/lightdm.conf"), *Path("/etc/lightdm").glob("lightdm.conf.d/*.conf"),
                 Path("/etc/gdm3/daemon.conf"), Path("/etc/gdm3/custom.conf")]
        for f in files:
            t = read(f) or ""
            found.update(re.findall(r"(?im)^\s*autologin-user\s*=\s*(\S+)", t))
            found.update(re.findall(r"(?im)^\s*AutomaticLogin\s*=\s*(\S+)", t))
        return found

    def match_critical(self) -> list[tuple]:
        """Catalog entries the README says are critical."""
        words = " ".join(self.r.critical_services).lower()
        words = re.sub(r"[^a-z0-9 -]", " ", words)
        tokens = set(words.split())
        hits = []
        for entry in SERVICE_CATALOG:
            keywords = entry[0].split()
            specific = [k for k in keywords if k not in GENERIC_WORDS]
            generic_hit = any(k in tokens for k in keywords)
            specific_hit = any(k in tokens for k in specific)
            pkgs = entry[1].split()
            installed = any(p in self.installed for p in pkgs)
            # "FTP" matches the FTP server that is actually installed; "vsftpd" matches exactly.
            if specific_hit or (generic_hit and installed):
                hits.append(entry)
        return hits

    def is_critical_pkg(self, pkg: str) -> bool:
        return any(pkg in e[1].split() for e in self.critical_entries)

    def readme_wants(self, name: str) -> bool:
        """True if the README names this as required (not as prohibited)."""
        low = name.lower()
        for req in self.r.required_software:
            if low == req.lower() or low.startswith(req.lower() + "-") and len(req) > 3:
                return True
        for ctx in self.r.mention_context(name):
            if not re.search(r"(?i)prohibit|unauthori[sz]ed|not allowed|remove|hacking|banned|forbidden", ctx):
                return True
        return False

    def readme_bans(self, name: str) -> bool:
        low = name.lower()
        if any(low == p.lower() or low.startswith(p.lower().split()[0]) for p in self.r.prohibited_software if p):
            return True
        return any(re.search(r"(?i)prohibit|unauthori[sz]ed|not allowed|remove|banned|forbidden", c)
                   for c in self.r.mention_context(name))

    # ======================================================================
    # PLAN: users and groups
    # ======================================================================
    def plan_users(self) -> None:
        r = self.r
        if not r.authorized:
            self.you("The README user lists could not be read: fix users and admins by hand.")
            return
        authorized = set(r.authorized)
        humans = self.human_users()
        names = {p.pw_name for p in pwd.getpwall()}
        admins_now = set().union(*(self.group_members(g) for g in ADMIN_GROUPS))

        odd_logged = sorted(u for u in self.logged_in if u not in authorized and u != "root")
        if odd_logged:
            self.you("Logged-in account(s) not in the README were NOT touched: " + ", ".join(odd_logged)
                     + " - remove them by hand if they really are unauthorized.")
        if self.operator and self.operator not in authorized:
            warn(f"You are logged in as '{self.operator}', who is not in the README lists. "
                 "Your own account is protected and will not be changed.")

        # Unauthorized users
        extra = sorted(p.pw_name for p in humans if p.pw_name not in authorized and p.pw_name not in self.protected_users)
        if extra:
            def delete_users(extra=extra):
                done = []
                for n in extra:
                    run(["pkill", "-KILL", "-u", n], 15)
                    cp = run(["userdel", n], 60)
                    if cp.returncode not in (0, 12):   # 12 = could not remove home/mail (fine)
                        cp = run(["userdel", "-f", n], 60)
                    if cp.returncode in (0, 12):
                        done.append(n)
                    else:
                        warn(f"could not delete {n}: {(cp.stdout or '').strip()}")
                return "deleted " + ", ".join(done)
            self.add("Users", ASK, f"Delete {len(extra)} user(s) that are not in the README: {', '.join(extra)}",
                     delete_users, note="Home folders are kept, so forensics evidence is not lost.", order=10)

        # Hidden UID 0 accounts
        uid0 = [p.pw_name for p in pwd.getpwall() if p.pw_uid == 0 and p.pw_name != "root"]
        if uid0:
            def del_uid0(uid0=uid0):
                for n in uid0:
                    must(["userdel", "-f", n], 60)
                return "deleted " + ", ".join(uid0)
            self.add("Users", ASK, f"Delete hidden root-level (UID 0) account(s): {', '.join(uid0)}", del_uid0, order=10)

        # Hidden system accounts that can log in
        shadow = self.shadow()
        sys_login = []
        for p in pwd.getpwall():
            if 0 < p.pw_uid < 1000 and p.pw_name not in authorized and re.search(r"/(ba|z|da|fi|k|c|tc)?sh$", p.pw_shell or ""):
                h = shadow.get(p.pw_name, ["", "*"])[1]
                if h and h[0] not in "*!":
                    sys_login.append(p.pw_name)
        if sys_login:
            def lock_sys(sys_login=sys_login):
                for n in sys_login:
                    must(["usermod", "-L", "-s", "/usr/sbin/nologin", n])
                return "locked " + ", ".join(sys_login)
            self.add("Users", ASK, f"Lock system account(s) that have a password and a login shell: {', '.join(sys_login)}",
                     lock_sys, note="Normal system accounts never have a password.", order=11)

        # Missing authorized users
        missing = [n for n in r.authorized if n not in names]
        if missing:
            def create(missing=missing):
                pw = self.password_for_new_users()
                for n in missing:
                    must(["useradd", "-m", "-s", "/bin/bash", n])
                    must(["chpasswd"], input_text=f"{n}:{pw}\n")
                return "created " + ", ".join(missing)
            self.add("Users", AUTO, f"Create missing README user(s): {', '.join(missing)}", create, order=12)

        # Groups from README instructions
        for g, members in r.groups.items():
            def fix_group(g=g, members=members):
                msgs = []
                try:
                    grp.getgrnam(g)
                except KeyError:
                    must(["groupadd", g])
                    msgs.append(f"created group {g}")
                for m in members:
                    if m in {p.pw_name for p in pwd.getpwall()} and m not in self.group_members(g):
                        must(["gpasswd", "-a", m, g])
                        msgs.append(f"added {m}")
                return "; ".join(msgs) or "already correct"
            self.add("Users", AUTO, f"Group '{g}': create if missing, add {', '.join(members) or '(nobody)'}", fix_group, order=13)

        # Admin rights
        add_admin = [a for a in r.admins if a not in admins_now]
        if add_admin:
            def give(add_admin=add_admin):
                for a in add_admin:
                    if a in {p.pw_name for p in pwd.getpwall()}:
                        must(["usermod", "-aG", "sudo", a])
                return "added to sudo: " + ", ".join(add_admin)
            self.add("Users", AUTO, f"Give README administrators admin rights (sudo): {', '.join(add_admin)}", give, order=14)

        remove_admin = []
        for g in ADMIN_GROUPS:
            try:
                gr = grp.getgrnam(g)
            except KeyError:
                continue
            for m in sorted(set(gr.gr_mem)):
                if m not in r.admins and m not in self.protected_users and m != "root":
                    remove_admin.append((m, g))
        if self.operator and self.operator not in r.admins and self.operator in admins_now:
            warn(f"You ({self.operator}) are not listed as an administrator, but your sudo rights are kept.")
        if remove_admin:
            def strip(remove_admin=remove_admin):
                done = []
                for m, g in remove_admin:
                    if m not in self.group_members(g):
                        continue        # already gone (e.g. the user was deleted earlier in this run)
                    must(["gpasswd", "-d", m, g])
                    done.append(f"{m} from {g}")
                return "removed " + (", ".join(done) or "nothing (already done)")
            self.add("Users", AUTO, "Remove admin rights from users the README does not list as administrators: "
                     + ", ".join(f"{m} ({g})" for m, g in remove_admin), strip, order=14)

        # Passwords for authorized users
        targets = [n for n in r.authorized if n not in self.protected_users and (n in names or n in missing)]
        if targets:
            def set_pw(targets=targets):
                pw = self.password_for_new_users()
                lines = "".join(f"{n}:{pw}\n" for n in targets if n in {p.pw_name for p in pwd.getpwall()})
                must(["chpasswd"], input_text=lines)
                return f"new password set for {len(targets)} user(s)"
            self.add("Passwords", ASK, f"Give {len(targets)} authorized user(s) a new strong password "
                     f"(everyone except you{', the auto-login account' if self.autologin else ''})",
                     set_pw, details=[", ".join(targets)],
                     note="Fixes 'changed insecure password' checks. You'll type the password once (or press Enter for a random one).",
                     order=15)

        # Must change password at next login (after passwords are set)
        nl = [n for n in r.change_at_next_login if n not in self.protected_users]
        if nl:
            def expire(nl=nl):
                for n in nl:
                    must(["chage", "-d", "0", n])
                return "will change at next login: " + ", ".join(nl)
            self.add("Passwords", AUTO, f"Force password change at next login (README): {', '.join(nl)}", expire, order=16)

        # Root account
        def lock_root():
            if not have("sudo"):
                raise RuntimeError("sudo is not installed - not locking root (you'd lose admin access)")
            sudoers = self.group_members("sudo")
            if self.operator and self.operator not in sudoers:
                raise RuntimeError(f"{self.operator} is not in the sudo group - not locking root")
            if not sudoers & set(self.r.admins):
                raise RuntimeError("no README administrator is in the sudo group - not locking root")
            must(["passwd", "-l", "root"])
            return "root password locked (use sudo instead)"
        self.add("Users", AUTO, "Lock the root password (no direct root logins; admins use sudo)", lock_root, order=17)

        # Empty passwords anywhere
        empty = [n for n, f in shadow.items() if f[1] == "" and n not in targets]
        if empty:
            self.you("Accounts with NO password (set or lock them): " + ", ".join(empty))

    def password_for_new_users(self) -> str:
        if not self.team_password:
            self.team_password = gen_password()
            self.generated_password = True
        return self.team_password

    # ======================================================================
    # PLAN: password policy / PAM
    # ======================================================================
    def plan_password_policy(self) -> None:
        def login_defs():
            t = read("/etc/login.defs") or ""
            for k, v in (("PASS_MAX_DAYS", "90"), ("PASS_MIN_DAYS", "7"), ("PASS_WARN_AGE", "14"),
                         ("LOGIN_RETRIES", "5")):
                t = set_directive(t, k, f"{k}\t{v}")
            self.write("/etc/login.defs", t)
            return "max 90 / min 7 / warn 14 days"
        self.add("Password policy", AUTO, "Password aging defaults in /etc/login.defs (max 90, min 7, warn 14 days)", login_defs, order=20)

        def chage_all():
            users = [p.pw_name for p in self.human_users() if p.pw_name in set(self.r.authorized) | self.protected_users]
            for u in users:
                run(["chage", "-M", "90", "-m", "7", "-W", "14", u])
            return f"applied to {len(users)} users"
        self.add("Password policy", AUTO, "Apply password aging to existing users (chage -M 90 -m 7 -W 14)", chage_all, order=21)

        def pwquality():
            self.backup("/etc/pam.d/common-password")
            msg = self.apt_install(["libpam-pwquality"])
            conf = read("/etc/security/pwquality.conf") or ""
            for k, v in (("minlen", "12"), ("ucredit", "-1"), ("lcredit", "-1"), ("dcredit", "-1"),
                         ("ocredit", "-1"), ("difok", "3"), ("maxrepeat", "3"), ("usercheck", "1"), ("retry", "3")):
                conf = set_directive(conf, k, f"{k} = {v}", r"\s*=")
            self.write("/etc/security/pwquality.conf", conf)
            return msg + "; pwquality.conf set (minlen 12, needs upper/lower/digit/symbol)"
        self.add("Password policy", AUTO, "Install libpam-pwquality and require complex 12+ character passwords", pwquality, order=22)

        faillock_note = ("Locks an account for 15 min after 5 wrong passwords (root is never locked). "
                         "Uses the answer-key method (pam-auth-update profiles). If you mistype your own "
                         "sudo password 5 times you wait 15 minutes, or run: faillock --user NAME --reset")
        self.add("Password policy", ASK, "Turn on account lockout (pam_faillock) after 5 failed logins",
                 self.do_faillock, note=faillock_note, order=23)

        def pam_lines():
            msgs = []
            cp_path = Path("/etc/pam.d/common-password")
            t = read(cp_path)
            if t is not None:
                new = edit_pam_lines(t, "password", "pam_unix.so", {"remember": "5", "minlen": "12"}, remove=("nullok", "nullok_secure"))
                if "pam_pwquality.so" not in new and pkg_installed("libpam-pwquality"):
                    lines = new.splitlines()
                    for i, l in enumerate(lines):
                        if re.match(r"^\s*password\s", l) and "pam_unix.so" in l:
                            lines.insert(i, "password\trequisite\t\t\tpam_pwquality.so retry=3")
                            msgs.append("added pam_pwquality line")
                            break
                    new = "\n".join(lines) + "\n"
                if self.write(cp_path, new):
                    msgs.append("common-password: remember=5 minlen=12")
            ca = Path("/etc/pam.d/common-auth")
            t = read(ca)
            if t is not None:
                new = edit_pam_lines(t, "auth", "pam_unix.so", {}, remove=("nullok", "nullok_secure"))
                if self.write(ca, new):
                    msgs.append("common-auth: nullok removed")
            return "; ".join(msgs) or "already correct"
        self.add("Password policy", AUTO, "PAM: no empty passwords (remove nullok), remember 5 old passwords, minimum length 12",
                 pam_lines, order=24)

    def do_faillock(self) -> str:
        cfg = Path("/usr/share/pam-configs")
        if not have("pam-auth-update"):
            raise RuntimeError("pam-auth-update not found")
        for f in ("common-auth", "common-account", "common-password", "common-session"):
            self.backup(f"/etc/pam.d/{f}")
        profiles = {
            "faillock": "Name: Lockout on failed logins\nDefault: no\nPriority: 0\nAuth-Type: Primary\nAuth:\n"
                        "\t[default=die]\t\t\tpam_faillock.so authfail\n",
            "faillock_reset": "Name: Reset lockout on success\nDefault: no\nPriority: 0\nAuth-Type: Additional\nAuth:\n"
                              "\trequired\t\t\tpam_faillock.so authsucc\n",
            "faillock_notify": "Name: Notify on account lockout\nDefault: no\nPriority: 1024\nAuth-Type: Primary\nAuth:\n"
                               "\trequisite\t\t\tpam_faillock.so preauth\n",
        }
        for name, body in profiles.items():
            self.write(cfg / name, body, 0o644)
        conf = read("/etc/security/faillock.conf") or ""
        for k, v in (("deny", "5"), ("unlock_time", "900"), ("fail_interval", "900")):
            conf = set_directive(conf, k, f"{k} = {v}", r"\s*=")
        self.write("/etc/security/faillock.conf", conf)
        cmd = ["pam-auth-update", "--package", "--enable", "faillock", "faillock_reset", "faillock_notify"]
        run(cmd, 60)
        auth = read("/etc/pam.d/common-auth") or ""
        if "pam_faillock.so" not in auth:
            # Local edits stop pam-auth-update; regenerate from the standard profiles.
            run(["pam-auth-update", "--package", "--force", "--enable", "faillock", "faillock_reset", "faillock_notify"], 60)
            auth = read("/etc/pam.d/common-auth") or ""
        ok = all(s in auth for s in ("pam_faillock.so preauth", "pam_faillock.so authfail", "pam_unix.so"))
        if not ok:
            for f in ("common-auth", "common-account", "common-password", "common-session"):
                self.restore(f"/etc/pam.d/{f}")
            for name in profiles:
                (cfg / name).unlink(missing_ok=True)
            raise RuntimeError("PAM did not come out as expected - restored the original PAM files")
        return "pam_faillock enabled (deny 5, unlock after 15 min)"

    # ======================================================================
    # PLAN: SSH
    # ======================================================================
    def plan_ssh(self) -> None:
        installed = "openssh-server" in self.installed
        critical = self.r.ssh_required or any(e[0].startswith("ssh") for e in self.critical_entries)
        mentioned = self.r.mentions("ssh") or self.r.mentions("openssh") or self.r.mentions("sshd")
        if not installed:
            if critical:
                self.add("SSH", AUTO, "Install openssh-server (README says SSH is required)",
                         lambda: self.apt_install(["openssh-server"]), order=29)
            else:
                return
        if not critical and not mentioned and self.r.critical_section_found and installed:
            def disable_ssh():
                run(["systemctl", "disable", "--now", "ssh.socket"], 60)
                must(["systemctl", "disable", "--now", "ssh"], 60)
                self.removed_services.add("ssh")
                return "SSH server stopped and disabled"
            self.add("SSH", ASK, "Disable the SSH server (README never mentions SSH and doesn't list it as critical)",
                     disable_ssh, default=False, note="Answer no if anyone must log in remotely.", order=30)
        self.add("SSH", AUTO, "Harden sshd: no root login, no empty passwords, no X11, max 4 tries "
                 "(password logins are left alone)", self.do_ssh, order=31)
        if critical:
            def keep_on():
                must(["systemctl", "enable", "--now", "ssh"], 60)
                return "ssh enabled and running"
            self.add("SSH", AUTO, "Keep the README-critical SSH service enabled and running", keep_on, order=32)
        keys = []
        for p in pwd.getpwall():
            f = Path(p.pw_dir) / ".ssh" / "authorized_keys"
            try:
                if f.is_file() and f.stat().st_size > 0 and not str(f).startswith(("/root/", "/home/")):
                    keys.append(str(f))   # /root and /home are handled by the Backdoors checks
            except OSError:
                pass
        if keys:
            self.you("SSH authorized_keys files in system accounts (planted keys are a backdoor - check them): "
                     + ", ".join(keys))

    def do_ssh(self) -> str:
        main = Path("/etc/ssh/sshd_config")
        if not main.exists():
            raise RuntimeError("no /etc/ssh/sshd_config")
        files = [main] + sorted(Path("/etc/ssh/sshd_config.d").glob("*.conf"))
        for f in files:
            self.backup(f)
        for f in files:
            self.write(f, ssh_harden_text(read(f) or "", f == main))
        Path("/run/sshd").mkdir(mode=0o755, exist_ok=True)
        chk = run(["sshd", "-t"], 30)
        if chk.returncode != 0:
            for f in files:
                self.restore(f)
            raise RuntimeError("sshd -t rejected the config; restored the original: " + (chk.stdout or "").strip()[-200:])
        eff = (run(["sshd", "-T", "-C", "user=root,host=localhost,addr=127.0.0.1"], 30).stdout or "").lower()
        a, _ = unit_state("ssh")
        if a == "active":
            run(["systemctl", "reload", "ssh"], 60)
        bad = [k for k in ("permitrootlogin no", "permitemptypasswords no") if k not in eff]
        return "sshd hardened and verified" + (f" (check: {bad})" if bad else "")

    # ======================================================================
    # PLAN: firewall
    # ======================================================================
    def plan_firewall(self) -> None:
        if self.r.firewall and self.r.firewall.lower() != "ufw":
            self.you(f"README says the firewall is {self.r.firewall} (not UFW) - set it up by hand.")
            return
        for unit in ("firewalld",):
            if unit_state(unit)[0] == "active":
                self.you(f"{unit} is running alongside UFW - the README wants UFW; consider disabling {unit}.")

        def ufw():
            self.apt_install(["ufw"])
            ports = self.needed_ports()
            for p in ports:
                run(["ufw", "allow", p], 30)
            must(["ufw", "default", "deny", "incoming"])
            must(["ufw", "default", "allow", "outgoing"])
            run(["ufw", "logging", "on"])
            must(["ufw", "--force", "enable"], 60)
            run(["systemctl", "enable", "ufw"], 30)
            return "UFW on (deny incoming); allowed: " + (", ".join(ports) or "nothing")
        self.add("Firewall", AUTO, "Turn on UFW: deny incoming, allow outgoing, logging on, "
                 "open only critical service ports", ufw, order=40)

        if self.is_root and have("ufw"):
            added = (run(["ufw", "show", "added"], 30).stdout or "").splitlines()
            needed = {p.split("/")[0] for p in self.needed_ports()}
            bad = []
            for line in added:
                m = re.match(r"^ufw (allow .*)$", line.strip())
                if m:
                    port = re.search(r"\b(\d{1,5})\b", m.group(1))
                    if port and port.group(1) not in needed:
                        bad.append(m.group(1))
            if bad:
                def delete_rules(bad=bad):
                    for rule in bad:
                        run(["ufw", "delete", *rule.split()], 30)
                    return "deleted: " + "; ".join(bad)
                self.add("Firewall", ASK, "Delete UFW allow-rules for ports no critical service needs: " + "; ".join(bad),
                         delete_rules, order=41)

    def needed_ports(self) -> list[str]:
        ports = []
        for e in self.critical_entries:
            if any(p in self.installed for p in e[1].split()) or e[0].startswith("ssh"):
                ports += e[3].split()
        if "ssh" not in self.removed_services and ("openssh-server" in self.installed or self.r.ssh_required):
            sshp = re.findall(r"(?m)^port (\d+)", (run(["sshd", "-T"], 20).stdout or "").lower())
            ports += [f"{p}/tcp" for p in (sshp or ["22"])]
        if self.args.extra_ports:
            ports += self.args.extra_ports.replace(",", " ").split()
        return list(dict.fromkeys(p for p in ports if p))

    # ======================================================================
    # PLAN: kernel, permissions, desktop
    # ======================================================================
    def plan_system(self) -> None:
        def sysctl():
            settings = {k: v for k, v in SYSCTL.items() if Path("/proc/sys/" + k.replace(".", "/")).exists()}
            fwd_users = [u for u in ("docker", "libvirtd", "lxd", "containerd") if unit_state(u)[0] == "active"]
            if not fwd_users and not re.search(r"(?i)router|forwarding|vpn|nat\b", self.r.text):
                settings.update(SYSCTL_FORWARD)
            t = read("/etc/sysctl.conf") or ""
            for k, v in settings.items():
                t = set_directive(t, k, f"{k} = {v}", r"\s*=")
            self.write("/etc/sysctl.conf", t)
            for f in sorted(Path("/etc/sysctl.d").glob("*.conf")):
                if f.is_symlink():
                    continue
                ft = read(f) or ""
                new = []
                for l in ft.splitlines():
                    m = re.match(r"^\s*([\w.]+)\s*=\s*(\S+)", l)
                    if m and m.group(1) in settings and m.group(2) != settings[m.group(1)]:
                        new.append("# [cyberpatriot] " + l)
                    else:
                        new.append(l)
                self.write(f, "\n".join(new) + "\n")
            run(["sysctl", "--system"], 60)
            run(["sysctl", "-p", "/etc/sysctl.conf"], 60)
            wrong = [k for k, v in settings.items()
                     if (run(["sysctl", "-n", k], 10).stdout or "").strip().split() != v.split()]
            return f"{len(settings)} settings" + (f"; not applied live: {', '.join(wrong)}" if wrong else "")
        self.add("Kernel", AUTO, "Kernel/network hardening in /etc/sysctl.conf (SYN cookies, ASLR, no redirects, "
                 "no IP forwarding, ...)", sysctl, order=45)

        def perms():
            fixes = [("/etc/passwd", 0o644, "root", "root"), ("/etc/group", 0o644, "root", "root"),
                     ("/etc/shadow", 0o640, "root", "shadow"), ("/etc/gshadow", 0o640, "root", "shadow"),
                     ("/etc/sudoers", 0o440, "root", "root"), ("/etc/crontab", 0o600, "root", "root"),
                     ("/etc/ssh/sshd_config", 0o600, "root", "root"), ("/boot/grub/grub.cfg", 0o400, "root", "root"),
                     ("/etc/passwd-", 0o600, "root", "root"), ("/etc/shadow-", 0o600, "root", "root"),
                     ("/etc/group-", 0o600, "root", "root"), ("/etc/gshadow-", 0o600, "root", "root")]
            fixes += [(str(f), 0o440, "root", "root") for f in Path("/etc/sudoers.d").glob("*") if f.is_file()]
            fixes += [(d, 0o700, "root", "root") for d in ("/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly",
                                                            "/etc/cron.weekly", "/etc/cron.monthly")]
            changed = []
            for path, mode, user, group in fixes:
                p = Path(path)
                if not p.exists():
                    continue
                try:
                    gid = grp.getgrnam(group).gr_gid
                except KeyError:
                    gid = 0
                st = p.stat()
                if (st.st_mode & 0o7777) != mode or st.st_uid != 0 or st.st_gid != gid:
                    os.chown(p, 0, gid)
                    os.chmod(p, mode)
                    changed.append(path)
            homes = []
            web_from_home = any(e[0].startswith(("apache", "nginx", "samba")) for e in self.critical_entries)
            if not web_from_home:
                for p in self.human_users():
                    h = Path(p.pw_dir)
                    if h.is_dir() and str(h).startswith("/home/") and (h.stat().st_mode & 0o027):
                        os.chmod(h, 0o750)
                        homes.append(p.pw_name)
            return f"fixed {len(changed)} file(s)" + (f", {len(homes)} home folder(s) set to 750" if homes else "")
        self.add("Permissions", AUTO, "Fix permissions: shadow/gshadow 640, passwd/group 644, sudoers 440, "
                 "cron, grub, home folders 750", perms, order=46)

        # Guest account + display manager
        if Path("/etc/lightdm").is_dir():
            def lightdm():
                msgs = []
                for f in [Path("/etc/lightdm/lightdm.conf"), *Path("/etc/lightdm/lightdm.conf.d").glob("*.conf")]:
                    t = read(f)
                    if t and re.search(r"(?im)^\s*allow-guest\s*=\s*true", t):
                        self.write(f, re.sub(r"(?im)^(\s*allow-guest\s*=\s*)true", r"\1false", t))
                        msgs.append(f.name)
                self.write("/etc/lightdm/lightdm.conf.d/99-cyberpatriot.conf",
                           "[Seat:*]\nallow-guest=false\ngreeter-allow-guest=false\n", 0o644)
                main = Path("/etc/lightdm/lightdm.conf")
                t = read(main)
                if t is not None and not re.search(r"(?im)^\s*allow-guest\s*=", t):
                    t = t if re.search(r"(?m)^\[Seat:\*\]", t) else t.rstrip() + "\n\n[Seat:*]\n"
                    t = re.sub(r"(?m)^\[Seat:\*\]\s*$", "[Seat:*]\nallow-guest=false", t, count=1)
                    self.write(main, t)
                return "guest login disabled" + (f" (fixed {', '.join(msgs)})" if msgs else "")
            self.add("Desktop", AUTO, "Disable the guest account (LightDM allow-guest=false)", lightdm, order=47)
        if self.autologin:
            def no_autologin():
                for f in [Path("/etc/lightdm/lightdm.conf"), *Path("/etc/lightdm/lightdm.conf.d").glob("*.conf"),
                          Path("/etc/gdm3/daemon.conf"), Path("/etc/gdm3/custom.conf")]:
                    t = read(f)
                    if t:
                        n = re.sub(r"(?im)^(\s*autologin-user\s*=.*)$", r"#\1", t)
                        n = re.sub(r"(?im)^(\s*AutomaticLoginEnable\s*=\s*)true", r"\1false", n)
                        self.write(f, n)
                return "automatic login turned off"
            self.add("Desktop", ASK, f"Turn off automatic login for {', '.join(sorted(self.autologin))}", no_autologin,
                     default=False, note="Sometimes scored. Only say yes if you know that account's password "
                                         "(the README usually lists it).", order=48)

        def misc():
            msgs = []
            run(["systemctl", "mask", "ctrl-alt-del.target"], 30)
            msgs.append("ctrl-alt-del reboot disabled")
            self.write("/etc/security/limits.d/99-cyberpatriot.conf", "* hard core 0\n", 0o644)
            msgs.append("core dumps off")
            if have("aa-status") or Path("/etc/apparmor.d").is_dir():
                run(["systemctl", "enable", "--now", "apparmor"], 60)
                msgs.append("AppArmor enabled")
            try:
                self.apt_install(["auditd"])
                run(["systemctl", "enable", "--now", "auditd"], 60)
                msgs.append("auditd on")
            except RuntimeError as e:
                msgs.append(f"auditd not installed ({e})")
            return ", ".join(msgs)
        self.add("System", AUTO, "Disable Ctrl+Alt+Del reboot, turn off core dumps, enable AppArmor and auditd", misc, order=49)

        # sudoers backdoors
        risky = []
        owned = self.dpkg_owned()
        for f in [Path("/etc/sudoers"), *sorted(Path("/etc/sudoers.d").glob("*"))]:
            if f.parent.name == "sudoers.d" and str(f) in owned:
                continue
            for l in (read(f) or "").splitlines():
                s = l.strip()
                if not s or s.startswith("#") and not s.startswith("#include"):
                    continue
                if re.search(r"NOPASSWD|!authenticate|^\s*ALL\s+ALL\s*=|\bDefaults\s+.*!(?:env_reset|requiretty|use_pty)", s):
                    risky.append((f, l))
                else:
                    m = re.match(r"^([a-z_][\w.-]*)\s+\S+\s*=", s)
                    if m and m.group(1) not in ("root", "Defaults") and m.group(1) not in self.r.admins \
                            and not s.startswith(("%", "Cmnd_Alias", "User_Alias", "Host_Alias", "Runas_Alias", "@", "#")):
                        risky.append((f, l))
        if risky:
            def fix_sudoers(risky=risky):
                files = {f for f, _ in risky}
                for f in files:
                    self.backup(f)
                    t = read(f) or ""
                    for ff, l in risky:
                        if ff == f:
                            t = t.replace(l + "\n", "# [cyberpatriot] " + l + "\n", 1)
                    self.write(f, t)
                if run(["visudo", "-c"], 30).returncode != 0:
                    for f in files:
                        self.restore(f)
                    raise RuntimeError("visudo -c failed; restored the original sudoers files")
                return f"commented out {len(risky)} line(s)"
            self.add("Sudo", ASK, f"Comment out {len(risky)} risky sudo rule(s) (NOPASSWD / !authenticate / non-admins)",
                     fix_sudoers, details=[f"{f}: {l.strip()}" for f, l in risky], order=50)

        self.you("Screen lock: Settings > Screensaver/Privacy > lock after a few minutes (per user, GUI).")

    # ======================================================================
    # PLAN: browsers
    # ======================================================================
    def plan_browsers(self) -> None:
        browser = (self.r.browser or "").lower()
        if browser in ("chromium", "firefox") and not any(p.startswith(browser) for p in self.installed):
            pkg = "chromium" if browser == "chromium" else ("firefox-esr" if self.profile.key == "debian12" else "firefox")
            self.add("Browser", AUTO, f"Install {pkg} (README: default browser)", lambda pkg=pkg: self.apt_install([pkg]), order=55)

        def chromium_policy():
            policy = {
                "DefaultPopupsSetting": 2,
                "SafeBrowsingProtectionLevel": 1,
                "DownloadRestrictions": 1,
                "PasswordManagerEnabled": False,
                "AutofillCreditCardEnabled": False,
                "AutofillAddressEnabled": False,
                "BlockThirdPartyCookies": True,
                "DefaultGeolocationSetting": 2,
                "DeveloperToolsAvailability": 2,
                "SitePerProcess": True,
                "RemoteAccessHostFirewallTraversal": False,
                "DnsOverHttpsMode": "automatic",
            }
            done = []
            for d in ("/etc/chromium/policies/managed", "/etc/opt/chrome/policies/managed",
                      "/etc/chromium-browser/policies/managed"):
                parent = Path(d).parents[1]
                if parent.exists() or d.startswith("/etc/chromium/"):
                    self.write(Path(d) / "cyberpatriot.json", json.dumps(policy, indent=2) + "\n", 0o644)
                    done.append(d)
            return "pop-ups blocked, safe browsing on, password saving off (" + ", ".join(done) + ")"
        if any(p.startswith(("chromium", "google-chrome")) for p in self.installed) or browser == "chromium":
            self.add("Browser", AUTO, "Chromium security policy: block pop-ups, Safe Browsing, no saved passwords "
                     "(JavaScript left ON)", chromium_policy, order=56)

        def firefox_policy():
            done = []
            for path in (Path("/usr/lib/firefox/distribution/policies.json"), Path("/etc/firefox/policies/policies.json"),
                         Path("/usr/lib/firefox-esr/distribution/policies.json")):
                if not path.parents[1].exists() and not str(path).startswith("/etc/firefox"):
                    continue
                data = {}
                try:
                    data = json.loads(read(path) or "{}")
                except ValueError:
                    data = {}
                pol = data.setdefault("policies", {})
                pol.update({
                    "PopupBlocking": {"Default": True, "Locked": True},
                    "DisableTelemetry": True,
                    "DisableFirefoxStudies": True,
                    "EnableTrackingProtection": {"Value": True, "Cryptomining": True, "Fingerprinting": True},
                    "PasswordManagerEnabled": False,
                    "DNSOverHTTPS": {"Enabled": True},
                    "ExtensionUpdate": True,
                    "AppAutoUpdate": True,
                })
                pol.setdefault("Preferences", {})
                pol["Preferences"].update({
                    "dom.disable_open_during_load": {"Value": True, "Status": "locked"},
                    "browser.safebrowsing.malware.enabled": {"Value": True, "Status": "locked"},
                    "browser.safebrowsing.phishing.enabled": {"Value": True, "Status": "locked"},
                    "browser.safebrowsing.downloads.enabled": {"Value": True, "Status": "locked"},
                })
                self.write(path, json.dumps(data, indent=2) + "\n", 0o644)
                done.append(str(path))
            return "pop-up blocking, safe browsing, tracking protection (" + ", ".join(done) + ")"
        if any(p in self.installed for p in ("firefox", "firefox-esr")):
            self.add("Browser", AUTO, "Firefox security policy: block pop-ups, Safe Browsing, tracking protection",
                     firefox_policy, order=57)

    # ======================================================================
    # PLAN: services
    # ======================================================================
    def plan_services(self) -> None:
        crit_units = set()
        for e in self.critical_entries:
            crit_units.update(e[2].split())
        to_disable, mentioned, bad = [], [], []
        for entry in SERVICE_CATALOG:
            kw, pkgs, units, ports, kind = entry
            if entry in self.critical_entries or kind == "careful":
                continue
            inst = [p for p in pkgs.split() if p in self.installed]
            live = []
            for u in units.split():
                if PROTECT_RE.search(u) or u in crit_units:
                    continue
                a, en = unit_state(u)
                if a in ("active", "activating") or en in ("enabled", "enabled-runtime"):
                    live.append(u)
            if not inst and not live:
                continue
            item = (kw.split()[0], inst, live)
            if kind == "bad":
                bad.append(item)
            elif any(self.readme_wants(k) for k in kw.split() if len(k) > 3 and k not in GENERIC_WORDS) and not any(
                    self.readme_bans(k) for k in kw.split() if len(k) > 3 and k not in GENERIC_WORDS):
                mentioned.append(item)
            elif live:
                to_disable.append(item)

        def disabler(items):
            def go():
                done = []
                for name, _pkgs, units in items:
                    for u in units:
                        run(["systemctl", "disable", "--now", u], 120)
                        if u.endswith(".socket"):
                            run(["systemctl", "mask", u], 30)
                        done.append(u)
                        self.removed_services.add(name)
                return "stopped and disabled: " + ", ".join(done)
            return go

        if bad:
            def purge_bad(bad=bad):
                disabler(bad)()
                pkgs = [p for _, inst, _ in bad for p in inst]
                return self.purge(pkgs, "insecure services") if pkgs else "disabled"
            self.add("Services", AUTO, "Remove insecure legacy services: " + ", ".join(n for n, _, _ in bad), purge_bad, order=60)
        if to_disable:
            self.add("Services", ASK, "Stop and disable services the README does not list as critical: "
                     + ", ".join(f"{n} ({'/'.join(u)})" for n, _, u in to_disable), disabler(to_disable),
                     note="These are the classic 'service has been disabled' points (apache2, nginx, vsftpd, squid, ...). "
                          "Packages stay installed.", order=61)
        if mentioned:
            self.add("Services", ASK, "Disable services the README MENTIONS (but doesn't list as critical): "
                     + ", ".join(n for n, _, _ in mentioned), disabler(mentioned), default=False,
                     note="Read the README sentence about it first. Disabling a needed service is a penalty.", order=62)
        for e in self.critical_entries:
            units = [u for u in e[2].split() if not u.endswith((".socket", ".path"))]
            if not units or e[4] == "careful":
                continue
            def keep(units=units):
                ok = []
                for u in units:
                    if unit_exists(u):
                        run(["systemctl", "enable", "--now", u], 120)
                        ok.append(u)
                return "running: " + (", ".join(ok) or "none found (is it installed?)")
            self.add("Services", AUTO, f"Keep README-critical service running: {e[0].split()[0]}", keep, order=63)
        if self.critical_entries:
            names = ", ".join(e[0].split()[0] for e in self.critical_entries)
            self.you(f"Critical services ({names}): the script hardened their standard settings; still read the "
                     "README for service-specific rules (which users/shares/sites, uploads, ports) and check them.")

        # Unknown listeners
        if have("ss"):
            known_ports = {int(p.split("/")[0]) for e in SERVICE_CATALOG for p in e[3].split() if p.split("/")[0].isdigit()}
            seen = {}
            for line in (run(["ss", "-H", "-tulpn"], 20).stdout or "").splitlines():
                f = line.split()
                if len(f) < 5:
                    continue
                m = re.search(r"^(.*):(\d+)$", f[4])
                if not m:
                    continue
                addr, port = m.group(1), int(m.group(2))
                if addr.startswith(("127.", "[::1]", "::1")) or "%lo" in addr:
                    continue          # only reachable from this computer
                if f[0] == "udp" and port >= 32768:
                    continue          # client sockets, not servers
                proc = re.search(r'users:\(\("([^"]+)"', line)
                pname = proc.group(1) if proc else "?"
                if port in known_ports or port in (53, 5353, 68, 67, 323, 546) or PROTECT_RE.search(pname):
                    continue
                seen[(f[0], port)] = pname
            if seen:
                self.you("Programs listening for network connections that no README service explains (check with "
                         "`sudo ss -tulpn`): " + ", ".join(f"{proto} {port} ({n})" for (proto, port), n in sorted(seen.items())))

    # ======================================================================
    # PLAN: prohibited software
    # ======================================================================
    def purge(self, pkgs: list[str], label: str) -> str:
        pkgs = [p for p in dict.fromkeys(pkgs) if pkg_installed(p)]
        if not pkgs:
            return "nothing to remove"
        safe, blocked = [], []
        for p in pkgs:
            sim = run(["apt-get", "-s", "purge", p], 120).stdout or ""
            gone = re.findall(r"(?m)^(?:Remv|Purg) (\S+)", sim)
            hit = [g for g in gone if PROTECTED_PKG_RE.match(g) or self.is_critical_pkg(g)
                   or (g != p and self.readme_wants(g))]
            (blocked if hit else safe).append(p)
            if hit:
                warn(f"not removing {p}: it would also remove {', '.join(hit[:5])}")
        if safe:
            must(APT + ["purge", *safe], 1800)
        if blocked:
            self.you(f"Not removed automatically ({label}) because apt would take important packages with it: "
                     + ", ".join(blocked))
        return f"removed: {', '.join(safe) or 'none'}" + (f"; kept {', '.join(blocked)}" if blocked else "")

    def plan_software(self) -> None:
        groups = {"hacking tools": RE_HACKING, "games": RE_GAMES, "file-sharing (P2P)": RE_P2P,
                  "remote-access tools": RE_REMOTE}
        auto, asked = [], []
        for label, rx in groups.items():
            for p in self.installed:
                if not rx.match(p) or self.is_critical_pkg(p):
                    continue
                if p in ("x11vnc", "vino", "xrdp") and any("vnc" in e[0] or "rdp" in e[0] for e in self.critical_entries):
                    continue
                base = re.split(r"[-]", p)[0]
                if self.readme_wants(p) or (len(base) > 3 and self.readme_wants(base) and not self.readme_bans(base)):
                    asked.append((label, p))
                else:
                    auto.append((label, p))
        # README "Prohibited software" list
        for item in self.r.prohibited_software:
            tok = re.sub(r"[^a-z0-9]+", "", item.lower())
            for p in self.installed:
                if len(tok) >= 4 and re.sub(r"[^a-z0-9]+", "", p).startswith(tok) and p not in [x for _, x in auto]:
                    auto.append(("README-prohibited", p))
        if auto:
            pk = [p for _, p in auto]
            self.add("Software", AUTO, f"Remove prohibited software ({len(pk)}): {', '.join(pk)}",
                     lambda pk=pk: self.purge(pk, "prohibited software"),
                     note="apt is simulated first; anything that would drag the desktop, sudo, ssh, "
                          "Chromium etc. with it is skipped.", order=65)
        if asked:
            pk = [p for _, p in asked]
            self.add("Software", ASK, f"Remove software the README seems to mention as needed: {', '.join(pk)}",
                     lambda pk=pk: self.purge(pk, "software"), default=False,
                     details=[c[:200] for p in pk for c in self.r.mention_context(p.split('-')[0])[:1]], order=66)
        review = [p for p in self.installed if RE_REVIEW.match(p) and not self.is_critical_pkg(p) and not self.readme_wants(p)]
        if review:
            self.you("Sometimes-prohibited programs to check against the README: " + ", ".join(review)
                     + "  (remove with: sudo apt purge NAME)")
        if have("snap"):
            snaps = [l.split()[0] for l in (run(["snap", "list"], 30).stdout or "").splitlines()[1:] if l.strip()]
            bad = [s for s in snaps if any(rx.match(s) for rx in groups.values())]
            if bad:
                self.you("Prohibited snap packages: " + ", ".join(bad) + "  (sudo snap remove NAME)")
        if have("flatpak"):
            apps = (run(["flatpak", "list", "--app", "--columns=application"], 30).stdout or "").split()
            if apps:
                self.you("Flatpak apps installed (check for games/hacking tools): " + ", ".join(apps))

    # ======================================================================
    # PLAN: updates
    # ======================================================================
    def plan_updates(self) -> None:
        osr = self.osr
        broken = self.check_sources()
        if broken:
            def restore_sources():
                self.write(*self.default_sources(), 0o644)
                self.apt_updated = False
                return "official software sources restored"
            path, content = self.default_sources()
            self.add("Updates", ASK, f"Software sources look wrong ({broken}). Restore the official ones in {path}",
                     restore_sources, details=content.strip().splitlines(), order=69)

        holds = (run(["apt-mark", "showhold"], 30).stdout or "").split()
        if holds:
            self.add("Updates", AUTO, f"Un-hold packages blocked from updating: {', '.join(holds)}",
                     lambda h=holds: (must(["apt-mark", "unhold", *h]), f"unheld {', '.join(h)}")[1], order=70)
        pins = [str(f) for f in Path("/etc/apt/preferences.d").glob("*") if f.is_file()] if Path("/etc/apt/preferences.d").is_dir() else []
        pins = [p for p in pins if re.search(r"Pin-Priority:\s*-", read(p) or "") and not re.search(r"(?m)^Package:\s*snapd\s*$", read(p) or "")]
        if pins:
            self.you("APT pin files block some updates (Pin-Priority negative): " + ", ".join(pins))

        def auto_updates():
            msgs = []
            try:
                self.apt_install(["unattended-upgrades"])
            except RuntimeError as e:
                msgs.append(f"unattended-upgrades not installed ({e})")
            body = ('APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Download-Upgradeable-Packages "1";\n'
                    'APT::Periodic::Unattended-Upgrade "1";\nAPT::Periodic::AutocleanInterval "7";\n')
            self.write("/etc/apt/apt.conf.d/20auto-upgrades", body, 0o644)
            p10 = Path("/etc/apt/apt.conf.d/10periodic")
            if p10.exists():
                t = read(p10) or ""
                for k, v in (("Update-Package-Lists", "1"), ("Download-Upgradeable-Packages", "1"),
                             ("AutocleanInterval", "7"), ("Unattended-Upgrade", "1")):
                    t = set_directive(t, f"APT::Periodic::{k}", f'APT::Periodic::{k} "{v}";')
                self.write(p10, t)
            if have("mintupdate-automation"):
                run(["mintupdate-automation", "upgrade", "enable"], 60)
                msgs.append("Mint automatic updates on")
            for t in ("apt-daily.timer", "apt-daily-upgrade.timer"):
                run(["systemctl", "enable", "--now", t], 30)
            return "daily update checks on" + (f"; {'; '.join(msgs)}" if msgs else "")
        self.add("Updates", AUTO, "Check for updates daily (APT periodic + unattended security upgrades)", auto_updates, order=71)

        key_pkgs = ["sudo", "openssh-server", "openssh-client", "openssl", "libssl3", "bash", "polkitd", "pkexec",
                    "policykit-1", "libpolkit-gobject-1-0", "chromium", "chromium-common", "firefox", "firefox-esr",
                    "ufw", "apt", "libc6", "systemd", "xz-utils", "linux-libc-dev", "openssh-sftp-server",
                    "libpam-modules", "libpam-runtime", "login", "passwd"]
        for e in self.critical_entries:
            key_pkgs += e[1].split()
        for s in self.r.required_software:
            if s.lower() in self.installed:
                key_pkgs.append(s.lower())
        key_pkgs = [p for p in dict.fromkeys(key_pkgs) if p in self.installed]

        def quick_upgrade(key_pkgs=key_pkgs):
            self.apt_update()
            must(APT + ["install", "--only-upgrade", *key_pkgs], 1800)
            return f"upgraded (if newer): {', '.join(key_pkgs)}"
        self.add("Updates", AUTO, "Quick-update the packages scoring checks most (sudo, OpenSSH, Chromium/Firefox, "
                 "critical services, ...)", quick_upgrade, details=[", ".join(key_pkgs)], order=72)

        def full():
            self.apt_update()
            rc = run_live(APT + ["upgrade", "--with-new-pkgs"], 5400)
            if rc != 0:
                raise RuntimeError(f"apt-get upgrade exit code {rc}")
            return "all available updates installed"
        self.add("Updates", ASK, "Install ALL other updates now (takes 5-30 min; runs last)", full,
                 note="'Install updates from important security updates' points. Runs at the very end so the "
                      "quick points land first.", order=99)

    def check_sources(self) -> str:
        files = [Path("/etc/apt/sources.list"), *Path("/etc/apt/sources.list.d").glob("*.list"),
                 *Path("/etc/apt/sources.list.d").glob("*.sources")]
        text = "\n".join(l for f in files for l in (read(f) or "").splitlines() if not l.lstrip().startswith("#"))
        if self.profile.key == "debian12":
            if "bookworm" not in text:
                return "no bookworm (Debian 12) source"
            if "security" not in text:
                return "no bookworm-security source"
        else:
            ub = self.osr.get("UBUNTU_CODENAME", "")
            if "linuxmint" not in text:
                return "no Linux Mint source"
            if ub and f"{ub}-security" not in text:
                return f"no {ub}-security source"
        return ""

    def default_sources(self) -> tuple[Path, str]:
        if self.profile.key == "debian12":
            body = ("deb http://deb.debian.org/debian bookworm main contrib non-free non-free-firmware\n"
                    "deb http://deb.debian.org/debian bookworm-updates main contrib non-free non-free-firmware\n"
                    "deb http://security.debian.org/debian-security bookworm-security main contrib non-free non-free-firmware\n")
            return Path("/etc/apt/sources.list"), body
        code = self.osr.get("VERSION_CODENAME", "")
        ub = self.osr.get("UBUNTU_CODENAME", "jammy")
        body = (f"deb http://packages.linuxmint.com {code} main upstream import backport\n\n"
                f"deb http://archive.ubuntu.com/ubuntu {ub} main restricted universe multiverse\n"
                f"deb http://archive.ubuntu.com/ubuntu {ub}-updates main restricted universe multiverse\n"
                f"deb http://archive.ubuntu.com/ubuntu {ub}-backports main restricted universe multiverse\n\n"
                f"deb http://security.ubuntu.com/ubuntu/ {ub}-security main restricted universe multiverse\n")
        return Path("/etc/apt/sources.list.d/official-package-repositories.list"), body

    # ======================================================================
    # PLAN: prohibited files
    # ======================================================================
    def walk(self, roots: list[str], max_depth: int = 8):
        for root in roots:
            base = Path(root)
            if not base.is_dir():
                continue
            base_depth = len(base.parts)
            for dirpath, dirs, files in os.walk(base, followlinks=False):
                depth = len(Path(dirpath).parts) - base_depth
                dirs[:] = [d for d in dirs if not PROTECT_RE.search(d) and d not in (".cache", "node_modules", ".git")
                           and depth < max_depth and not os.path.ismount(os.path.join(dirpath, d))]
                for fn in files:
                    yield Path(dirpath) / fn

    def plan_files(self) -> None:
        roots = ["/home", "/root", "/tmp", "/var/tmp"]
        media = []
        for p in self.walk(roots):
            if p.suffix.lower() in MEDIA_EXT and not p.is_symlink() and not PROTECT_RE.search(str(p)):
                media.append(p)
        if media:
            def move_media(media=media):
                n = 0
                for p in media:
                    if p.exists():
                        self.quarantine(p)
                        n += 1
                return f"moved {n} file(s) to {self.backup_dir}/quarantine"
            self.add("Files", ASK, f"Remove {len(media)} music/video file(s) from home folders",
                     move_media, details=[str(p) for p in media],
                     note="They are moved into the backup folder (not destroyed), so a mistake can be undone.",
                     order=80)
        other = []
        for p in self.walk(["/srv", "/var/www", "/var/ftp", "/opt", "/usr/local", "/usr/games"], 6):
            if p.suffix.lower() in MEDIA_EXT and not PROTECT_RE.search(str(p)):
                other.append(str(p))
        if other:
            self.you("Media files in server/shared folders (NOT removed - FTP/web files may be required): "
                     + ", ".join(other[:15]) + (" ..." if len(other) > 15 else ""))

        owned = self.dpkg_owned()
        tools = []
        for p in self.walk(["/home", "/root", "/opt", "/usr/games", "/usr/local", "/srv", "/tmp", "/var/tmp"], 5):
            name = p.name.lower()
            if (name.endswith(TOOL_EXT) or name.endswith(".tar.gz")) and TOOL_NAME_RE.search(name) \
                    and str(p) not in owned and not PROTECT_RE.search(str(p)):
                tools.append(p)
        if tools:
            def move_tools(tools=tools):
                for p in tools:
                    if p.exists():
                        self.quarantine(p)
                return f"moved {len(tools)} file(s) to quarantine"
            self.add("Files", ASK, f"Remove {len(tools)} hacking-tool file(s)/archive(s) not installed by apt",
                     move_tools, details=[str(p) for p in tools], order=81)

        # Unowned folders in system locations (classic hiding place for backdoors)
        odd = []
        for base in ("/usr/share", "/opt", "/usr/lib", "/var/lib"):
            b = Path(base)
            if not b.is_dir() or not owned:
                continue
            for d in b.iterdir():
                if d.is_dir() and not d.is_symlink() and str(d) not in owned and not PROTECT_RE.search(str(d)) \
                        and base in ("/usr/share", "/opt"):
                    progs = [f for f in self.walk([str(d)], 3) if f.suffix in (".py", ".sh", ".pl", ".rb", ".php", ".elf")
                             or (f.is_file() and os.access(f, os.X_OK) and not f.suffix)]
                    if progs:
                        odd.append(f"{d} ({progs[0].name}{' +' + str(len(progs) - 1) if len(progs) > 1 else ''})")
        for base in ("/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin"):
            b = Path(base)
            if b.is_dir() and owned:
                for f in b.iterdir():
                    if f.is_file() and not f.is_symlink() and str(f) not in owned and str(f).replace("/usr", "", 1) not in owned \
                            and not PROTECT_RE.search(str(f)):
                        odd.append(str(f))
        if odd:
            self.you("Files/folders NOT installed by any package (look inside - backdoors and forensics answers hide here): "
                     + ", ".join(odd[:25]) + (" ..." if len(odd) > 25 else ""))

    def dpkg_owned(self) -> set[str]:
        if getattr(self, "_owned_cache", None) is not None:
            return self._owned_cache
        self._owned_cache = self._dpkg_owned()
        return self._owned_cache

    def _dpkg_owned(self) -> set[str]:
        owned = set()
        info = Path("/var/lib/dpkg/info")
        if not info.is_dir():
            return owned
        for f in info.glob("*.list"):
            for line in (read(f) or "").splitlines():
                owned.add(line)
        for extra in list(owned):
            if extra.startswith("/bin/") or extra.startswith("/sbin/") or extra.startswith("/lib/"):
                owned.add("/usr" + extra)
        return owned

    # ======================================================================
    # PLAN: backdoors
    # ======================================================================
    def plan_backdoors(self) -> None:
        owned = self.dpkg_owned()
        cron_hits: list[tuple[Path, str]] = []
        cron_files = [Path("/etc/crontab"), *Path("/etc/cron.d").glob("*"),
                      *[f for d in ("hourly", "daily", "weekly", "monthly") for f in Path(f"/etc/cron.{d}").glob("*")],
                      *Path("/var/spool/cron/crontabs").glob("*"), *Path("/var/spool/cron").glob("*")]
        for f in cron_files:
            if not f.is_file() or PROTECT_RE.search(str(f)):
                continue
            for l in (read(f) or "").splitlines():
                if l.strip() and not l.lstrip().startswith("#") and BACKDOOR_RE.search(l):
                    cron_hits.append((f, l))
        scripts = set()
        for _, l in cron_hits:
            for path in re.findall(r"(/[\w./-]+)", l):
                p = Path(path)
                if p.is_file() and path not in owned and not path.startswith(("/dev/", "/bin/", "/usr/bin/")):
                    scripts.add(path)
        if cron_hits:
            def fix_cron(cron_hits=cron_hits, scripts=scripts):
                for f in {f for f, _ in cron_hits}:
                    t = read(f) or ""
                    for ff, l in cron_hits:
                        if ff == f:
                            t = t.replace(l, "# [cyberpatriot removed] " + l, 1)
                    self.write(f, t)
                for s in scripts:
                    if Path(s).exists():
                        self.quarantine(s)
                for b in ("/usr/bin/nc.traditional", "/bin/nc.traditional"):
                    if any("nc.traditional" in l for _, l in cron_hits) and Path(b).exists() and not pkg_installed("netcat-traditional"):
                        self.quarantine(b)
                run(["systemctl", "restart", "cron"], 30)
                return f"disabled {len(cron_hits)} cron line(s)" + (f", quarantined {', '.join(scripts)}" if scripts else "")
            self.add("Backdoors", ASK, f"Disable {len(cron_hits)} suspicious cron job(s) (netcat / reverse shell)",
                     fix_cron, details=[f"{f}: {l.strip()}" for f, l in cron_hits] + [f"script: {s}" for s in scripts],
                     note="Answer forensics questions about these FIRST.", order=85)

        # Suspicious listening processes
        sus = []
        if have("ss"):
            for line in (run(["ss", "-H", "-tulpn"], 20).stdout or "").splitlines():
                m = re.search(r":(\d+)\s", line + " ")
                pid = re.search(r"pid=(\d+)", line)
                pname = re.search(r'users:\(\("([^"]+)"', line)
                if not (m and pid):
                    continue
                name = pname.group(1) if pname else ""
                if PROTECT_RE.search(name):
                    continue
                cmd = (read(f"/proc/{pid.group(1)}/cmdline") or "").replace("\x00", " ").strip()
                if PROTECT_RE.search(cmd):
                    continue
                port = int(re.findall(r":(\d+)", line.split()[4])[-1]) if re.findall(r":(\d+)", line.split()[4]) else 0
                interp = re.match(r"(python[0-9.]*|perl|ruby|php|nc|ncat|netcat|nc\.traditional|nc\.openbsd|socat|bash|sh)$", name)
                if (interp or port in BAD_PORTS) and int(pid.group(1)) not in [s[0] for s in sus]:
                    sus.append((int(pid.group(1)), port, name, cmd))
        units_bad = []
        for f in Path("/etc/systemd/system").glob("*.service"):
            if f.is_symlink() or PROTECT_RE.search(f.name):
                continue
            t = read(f) or ""
            ex = " ".join(re.findall(r"(?m)^\s*ExecStart\S*\s*=\s*(.*)$", t))
            if BACKDOOR_RE.search(ex) or re.search(r"(/tmp/|/dev/shm/|/var/tmp/|/\.[a-z])", ex) or \
                    any(cmd and cmd.split()[-1] in ex for _, _, _, cmd in sus):
                units_bad.append((f, ex))
        if sus or units_bad:
            def kill_backdoors(sus=sus, units_bad=units_bad):
                msgs = []
                for f, _ in units_bad:
                    run(["systemctl", "disable", "--now", f.name], 60)
                    self.quarantine(f)
                    msgs.append(f"removed unit {f.name}")
                run(["systemctl", "daemon-reload"], 30)
                for pid, port, name, cmd in sus:
                    files = [w for w in cmd.split() if w.startswith("/") and Path(w).is_file() and w not in owned]
                    run(["kill", "-9", str(pid)], 10)
                    for w in files:
                        self.quarantine(w)
                    msgs.append(f"killed {name} on port {port}" + (f" and quarantined {', '.join(files)}" if files else ""))
                return "; ".join(msgs)
            self.add("Backdoors", ASK, f"Stop {len(sus)} suspicious listening program(s) and {len(units_bad)} suspicious "
                     f"service unit(s), and quarantine their script files", kill_backdoors,
                     details=[f"pid {pid} port {port}: {cmd or name}" for pid, port, name, cmd in sus]
                     + [f"unit {f}: {ex}" for f, ex in units_bad],
                     note="Forensics questions often ask WHERE the backdoor is: answer them before saying yes.", order=86)

        if (read("/etc/rc.local") or "").strip() and re.search(r"(?m)^[^#\n]*\S", re.sub(r"(?m)^exit 0\s*$", "", read("/etc/rc.local") or "")):
            self.you("/etc/rc.local runs commands at boot - check it.")
        hosts = [l for l in (read("/etc/hosts") or "").splitlines() if l.strip() and not l.startswith("#")
                 and not re.match(r"^\s*(127\.0\.[01]\.1|::1|ff0\d::|fe00::)", l)]
        if hosts:
            self.you("Unusual /etc/hosts entries: " + " | ".join(hosts[:6]))
        aliases = []
        for p in [Path("/etc/bash.bashrc"), Path("/etc/profile"), *Path("/etc/profile.d").glob("*.sh"),
                  *[Path(u.pw_dir) / n for u in self.human_users() + [pwd.getpwnam("root")]
                    for n in (".bashrc", ".bash_aliases", ".profile")]]:
            for l in (read(p) or "").splitlines():
                if re.match(r"^\s*alias\s+(sudo|su|passwd|apt|apt-get|ssh|chage|useradd|systemctl)=", l) or BACKDOOR_RE.search(l):
                    aliases.append(f"{p}: {l.strip()}")
        if aliases:
            self.you("Suspicious aliases/commands in login scripts: " + " | ".join(aliases[:8]))
        if Path("/etc/ld.so.preload").exists() and (read("/etc/ld.so.preload") or "").strip():
            self.you("/etc/ld.so.preload is not empty (rootkit trick) - check it.")

    # ======================================================================
    # Run phases
    # ======================================================================
    def build_plan(self) -> None:
        steps = [("users", self.plan_users), ("password policy", self.plan_password_policy), ("ssh", self.plan_ssh),
                 ("firewall", self.plan_firewall), ("system", self.plan_system), ("browsers", self.plan_browsers),
                 ("services", self.plan_services), ("software", self.plan_software), ("updates", self.plan_updates),
                 ("files", self.plan_files), ("backdoors", self.plan_backdoors)]
        import cp_platinum
        steps += cp_platinum.plan_all_steps(self)
        for name, fn in steps:
            print(f"  scanning {name} ...", flush=True)
            try:
                fn()
            except Exception as e:  # keep going: one broken check must not stop the rest
                warn(f"scan of {name} failed: {e}")
        self.actions.sort(key=lambda a: a.order)

    def show_plan(self) -> None:
        import cp_platinum
        try:
            cp_platinum.show_forensics(self)
        except Exception as e:
            warn(f"forensics scan failed: {e}")
        header("What will happen")
        auto = [a for a in self.actions if a.tier == AUTO]
        ask = [a for a in self.actions if a.tier == ASK]
        say(f"{C.G}{C.BOLD}AUTO - done without asking ({len(auto)}):{C.X}")
        for a in auto:
            say(f"  {C.G}[AUTO]{C.X} {a.section}: {a.title}")
        say(f"\n{C.Y}{C.BOLD}ASK - needs your yes/no ({len(ask)}):{C.X}")
        for a in ask:
            say(f"  {C.Y}[ASK]{C.X}  {a.section}: {a.title}  {C.D}(default: {'yes' if a.default else 'no'}){C.X}")
            for d in a.details[:12]:
                say(f"           {C.D}- {d}{C.X}")
            if len(a.details) > 12:
                say(f"           {C.D}... and {len(a.details) - 12} more{C.X}")

    def ask_questions(self) -> None:
        ask = [a for a in self.actions if a.tier == ASK]
        for a in self.actions:
            if a.tier == AUTO:
                a.approved = True
        if not ask:
            return
        header(f"{len(ask)} question(s) - answer them now, then the script runs by itself")
        for i, a in enumerate(ask, 1):
            say(f"\n{C.Y}{C.BOLD}[{i}/{len(ask)}] {a.section}:{C.X} {a.title}")
            for d in a.details[:25]:
                say(f"      {C.D}- {d}{C.X}")
            if len(a.details) > 25:
                say(f"      {C.D}... and {len(a.details) - 25} more{C.X}")
            if a.note:
                say(f"      {C.B}why/risk:{C.X} {a.note}")
            if self.args.auto_only:
                a.approved = False
            elif self.args.yes:
                a.approved = a.default
                say(f"      -> {'yes' if a.approved else 'no'} (default, --yes)")
            else:
                a.approved = yes_no("      Do it?", a.default)
            if a.approved and a.section == "Passwords" and "new strong password" in a.title:
                typed = None if self.args.yes else prompt_password()
                if typed:
                    self.team_password, self.generated_password = typed, False
                else:
                    self.team_password, self.generated_password = gen_password(), True

    def execute(self) -> None:
        header("Applying fixes")
        todo = [a for a in self.actions if a.approved]
        for i, a in enumerate(todo, 1):
            tag = f"{C.G}[AUTO]{C.X}" if a.tier == AUTO else f"{C.Y}[ASK ]{C.X}"
            say(f"\n{C.BOLD}({i}/{len(todo)}){C.X} {tag} {a.section}: {a.title}")
            try:
                msg = a.func()
                a.status, a.message = "DONE", str(msg or "done")
                say(f"    {C.G}OK{C.X} {a.message}")
            except Exception as e:
                a.status, a.message = "FAILED", str(e)
                say(f"    {C.R}FAILED{C.X} {e}")
        for a in self.actions:
            if not a.approved:
                a.status = "SKIPPED"

    def summary(self) -> None:
        header("Summary")
        for st, col in (("DONE", C.G), ("FAILED", C.R), ("SKIPPED", C.D)):
            items = [a for a in self.actions if a.status == st]
            if items:
                say(f"{col}{C.BOLD}{st} ({len(items)}){C.X}")
                for a in items:
                    say(f"  {col}-{C.X} {a.section}: {a.title}" + (f"  {C.D}[{a.message}]{C.X}" if a.message and st != "SKIPPED" else ""))
        if self.team_password and any(a.status == "DONE" and ("password" in a.title or "Create" in a.title) for a in self.actions):
            pwfile = self.backup_dir / "NEW-USER-PASSWORD.txt"
            pwfile.write_text(self.team_password + "\n")
            os.chmod(pwfile, 0o600)
            if self.generated_password:
                say(f"\n{C.M}{C.BOLD}New password given to users: {self.team_password}{C.X}  (also saved in {pwfile}, root-only)")
            else:
                say(f"\n{C.M}New user password is the one you typed (also saved in {pwfile}, root-only).{C.X}")
        self.print_todo()
        say(f"\nBackups of every changed file + quarantined files: {self.backup_dir}")
        say("Now open the Scoring Report and refresh it. If the score DROPS, undo the last thing that ran.")

    def print_todo(self) -> None:
        header("YOUR to-do list (the script can't decide these)")
        base = [
            "Answer the Forensics Questions (if not done) - evidence may live in the quarantine folder now.",
            "Read every README instruction below and check it is done.",
        ]
        for i, t in enumerate(base + self.todo, 1):
            say(f"  {C.M}[YOU]{C.X} {i}. {t}")
        if self.r.instructions:
            say(f"\n{C.BOLD}README instructions (tick each one off):{C.X}")
            for s in self.r.instructions:
                say(f"   [ ] {s}")

    def save_log(self) -> None:
        if self.plan_only or not self.is_root:
            return
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        (self.backup_dir / "run.log").write_text("\n".join(LOG_LINES) + "\n")


# --------------------------------------------------------------------------
# Prompts
# --------------------------------------------------------------------------
def yes_no(q: str, default: bool) -> bool:
    hint = "[Y/n]" if default else "[y/N]"
    while True:
        try:
            ans = input(f"{q} {hint} ").strip().lower()
        except EOFError:
            return default
        if not ans:
            return default
        if ans in ("y", "yes"):
            return True
        if ans in ("n", "no"):
            return False


def strong(pw: str) -> bool:
    classes = sum(bool(re.search(rx, pw)) for rx in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    return len(pw) >= 12 and classes >= 4 and ":" not in pw and "\n" not in pw


def gen_password() -> str:
    alphabet = string.ascii_letters + string.digits + "!@#%^*-_=+"
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(16))
        if strong(pw):
            return pw


def prompt_password() -> str | None:
    say("      Type the new password for these users (12+ chars, upper, lower, number, symbol).")
    say("      Press Enter on an empty line to have a random one made for you.")
    for _ in range(3):
        try:
            a = getpass.getpass("      New password: ")
        except (EOFError, KeyboardInterrupt):
            return None
        if not a:
            return None
        b = getpass.getpass("      Again: ")
        if a != b:
            warn("they don't match, try again")
        elif not strong(a):
            warn("too weak: needs 12+ characters with upper, lower, number and symbol (no ':')")
        else:
            return a
    return None


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def pick_readme(args) -> tuple[str, str]:
    if args.readme:
        return cp_readme.load_readme_text(args.readme)
    homes = []
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user:
        try:
            homes.append(Path(pwd.getpwnam(sudo_user).pw_dir))
        except KeyError:
            pass
    homes += sorted(Path("/home").glob("*")) + [Path("/root"), Path.cwd()]
    cands = cp_readme.find_readme_candidates(homes)
    errors = []
    for c in cands:
        try:
            say(f"Trying README: {c}")
            return cp_readme.load_readme_text(str(c))
        except Exception as e:
            errors.append(f"{c}: {e}")
            warn(f"could not read {c}: {e}")
    say("\nNo README found automatically" + (" (" + "; ".join(errors) + ")" if errors else "") + ".")
    say("Paste the README web address, or the path of a saved README file (.html/.mhtml/.txt):")
    src = input("> ").strip().strip("'\"")
    if not src:
        raise SystemExit("No README given - stopping. Without the README the script can't know who is authorized.")
    return cp_readme.load_readme_text(src)


def main(profile_key: str, argv: list[str] | None = None) -> int:
    profile = PROFILES[profile_key]
    ap = argparse.ArgumentParser(description=f"CyberPatriot {profile.label} hardening script (v{VERSION})")
    ap.add_argument("--readme", help="README web address or file (.desktop, .html, .mhtml, .txt). Default: found on the Desktop")
    ap.add_argument("--plan", action="store_true", help="Only SHOW what would happen. Changes nothing (works without sudo)")
    ap.add_argument("--auto-only", action="store_true", help="Do only the AUTO fixes; answer 'no' to every question")
    ap.add_argument("--yes", action="store_true", help="Answer every question with its default (random user password)")
    ap.add_argument("--extra-ports", default="", help="Extra firewall ports to allow, e.g. '8080/tcp,53/udp'")
    ap.add_argument("--force-os", action="store_true", help="Run even if this is not " + profile.label)
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args(argv)
    if sys.stdout.isatty() and not args.no_color:
        C.enable()

    header(f"CyberPatriot {profile.label} hardener v{VERSION}" + ("   [PLAN MODE - nothing will change]" if args.plan else ""))
    osr = os_release()
    host = f"{osr.get('NAME', '?')} {osr.get('VERSION_ID', '?')}"
    os_ok = osr.get("ID") in profile.os_ids and osr.get("VERSION_ID", "").split(".")[0] in profile.versions
    say(f"This computer: {host}")
    if not os_ok:
        warn(f"This script is for {profile.label}, but this computer is {host}.")
        if not args.plan and not args.force_os:
            other = "mint.py" if profile.key == "debian12" else "debian12.py"
            say(f"Use {other} instead (or add --force-os if you are sure).")
            return 2
    if not args.plan and os.geteuid() != 0:
        say("Run it with sudo:  sudo python3 " + sys.argv[0] + "   (or add --plan to just look)")
        return 2

    try:
        text, src = pick_readme(args)
    except Exception as e:
        say(f"{C.R}Could not read the README: {e}{C.X}")
        return 2
    readme = cp_readme.parse_readme(text, src)

    header("What the README says (check this carefully!)")
    for line in cp_readme.summary_lines(readme):
        say("  " + line)
    if readme.os_name:
        want = readme.os_name.split()[0]
        if want not in host.lower() and not (want == "mint" and "mint" in host.lower()):
            warn(f"The README is for '{readme.os_name}' but this computer is {host}. Is this the right README?")
    if not readme.authorized:
        warn("No users found in the README. User fixes will be skipped - do them by hand.")
    if not readme.critical_section_found:
        warn("No 'Critical Services' found. Services will only be disabled if you say yes.")

    if not args.plan:
        say("")
        if not yes_no(f"{C.BOLD}Are the users, admins and critical services above correct?{C.X}", False):
            say("Stopping. Fix the README path (--readme) or do these steps by hand. Nothing was changed.")
            return 1
        say(f"\n{C.Y}Have you answered (or at least read and saved evidence for) every Forensics Question?{C.X}")
        say("Changes can destroy the evidence. Also: entered the Unique Identifier? Taken a VM snapshot?")
        if not yes_no("Ready to start?", False):
            say("OK - do the forensics questions first, then run this again. Nothing was changed.")
            return 1

    h = Hardener(args, profile, readme)
    if h.operator:
        say(f"\nYour account: {h.operator} (protected).  Auto-login: {', '.join(sorted(h.autologin)) or 'none'} (protected).")
    header("Scanning the computer (read-only)")
    h.build_plan()
    h.show_plan()

    if args.plan:
        h.print_todo()
        say(f"\n{C.BOLD}Plan mode: nothing was changed.{C.X} Run again without --plan (with sudo) to apply.")
        return 0

    h.backup_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(h.backup_dir.parent, 0o700)
    os.chmod(h.backup_dir, 0o700)
    h.ask_questions()
    start = time.time()
    try:
        h.execute()
    except KeyboardInterrupt:
        warn("Interrupted - some fixes did not run.")
    h.summary()
    say(f"\nFinished in {int(time.time() - start) // 60} min {int(time.time() - start) % 60} s.")
    h.save_log()
    return 0
