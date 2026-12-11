#!/usr/bin/env python3
"""CyberPatriot Debian hardening assistant.

This tool is intentionally interactive and README-driven. It does not run in
an unattended/auto-approve mode. Every change is previewed and requires an
explicit confirmation. It uses only Python's standard library and Debian
system tools.

It never displays, stores, logs, or uses README password values (password fields
are redacted before policy parsing), never removes an authorized account/home
directory, never touches CCS/CyberPatriot scoring processes,
never changes date/time/timezone, never resets UFW, never overwrites APT
sources, and never removes Chromium, OpenSSH, LightDM, or UFW.
"""

from __future__ import annotations

import argparse
import email.policy
import fcntl
import getpass
import grp
import logging
import os
import pwd
import re
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path

APP_NAME = "CyberPatriot Debian Hardener"
PROTECTED_PACKAGE_PREFIXES = ("chromium", "openssh", "ssh", "lightdm", "ufw")
CANDIDATE_SERVICES = ("apache2", "vsftpd")


class SafeHTMLText(HTMLParser):
    """Extract visible HTML text while preserving block boundaries."""

    BLOCKS = {
        "address", "article", "blockquote", "br", "dd", "div", "dl", "dt",
        "fieldset", "figcaption", "figure", "footer", "h1", "h2", "h3", "h4",
        "h5", "h6", "header", "hr", "li", "main", "ol", "p", "pre", "section",
        "table", "tr", "td", "th", "caption", "ul",
    }

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.skip_stack: list[str] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag in {"script", "style", "svg", "noscript"}:
            self.skip_stack.append(tag)
            return
        if not self.skip_stack and tag in self.BLOCKS:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if self.skip_stack:
            if tag == self.skip_stack[-1]:
                self.skip_stack.pop()
            return
        if tag in self.BLOCKS:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self.skip_stack:
            self.parts.append(data)

    def get_text(self) -> str:
        raw = "".join(self.parts).replace("\xa0", " ")
        cleaned: list[str] = []
        for line in raw.splitlines():
            # Preserve separate preformatted username rows while normalizing HTML whitespace.
            line = re.sub(r"[\t\r ]+", " ", line).strip()
            if line:
                cleaned.append(line)
            elif cleaned and cleaned[-1] != "":
                cleaned.append("")
        return "\n".join(cleaned)


@dataclass
class ReadmeProfile:
    source: Path
    text: str = ""
    parsed_nonempty: bool = False
    admins: set[str] = field(default_factory=set)
    users: set[str] = field(default_factory=set)
    critical_services: set[str] = field(default_factory=set)
    required_software: set[str] = field(default_factory=set)
    prohibited_software: set[str] = field(default_factory=set)
    browser_name: str | None = None
    firewall_name: str | None = None
    display_manager_name: str | None = None
    debian_major: int | None = None
    chromium_required: bool = False
    ufw_required: bool = False
    lightdm_required: bool = False
    ssh_required: bool = False
    root_login_forbidden: bool = False
    protect_ccs: bool = False
    protect_authorized_accounts: bool = False
    no_time_changes: bool = False
    forensics_warning: bool = False
    unique_identifier_warning: bool = False
    nonwork_media_prohibited: bool = False
    hacking_tools_prohibited: bool = False
    account_section_found: bool = False
    critical_services_section_found: bool = False
    only_authorized_users: bool = False
    official_business_only: bool = False

    @property
    def authorized(self) -> set[str]:
        return self.admins | self.users

    @classmethod
    def load(cls, path: Path) -> "ReadmeProfile":
        if not path.is_file():
            raise ValueError(f"README file does not exist or is not a regular file: {path}")
        raw = path.read_bytes()
        suffix = path.suffix.lower()
        extracted = ""
        if suffix in {".mhtml", ".mht"} or raw[:40].lower().find(b"mime-version:") >= 0:
            message = BytesParser(policy=email.policy.default).parsebytes(raw)
            parts = list(message.walk()) if message.is_multipart() else [message]
            candidate = next((p for p in parts if p.get_content_type() == "text/html"), None)
            if candidate is None:
                candidate = next((p for p in parts if p.get_content_type() == "text/plain"), None)
            if candidate is None:
                raise ValueError("MHTML README contains no text/html or text/plain part.")
            payload = candidate.get_content()
            if isinstance(payload, bytes):
                payload = payload.decode(candidate.get_content_charset() or "utf-8", errors="replace")
            extracted = str(payload)
        elif suffix in {".html", ".htm", ".xhtml"} or raw.lstrip().lower().startswith((b"<!doctype html", b"<html")):
            extracted = raw.decode("utf-8", errors="replace")
        elif suffix in {".txt", ".md", ".readme"}:
            extracted = raw.decode("utf-8", errors="replace")
        else:
            # Plain text is accepted when file extension is unusual; binary files are rejected.
            if b"\x00" in raw[:4096]:
                raise ValueError("Unsupported/binary README. Use MHTML, HTML, Markdown, or plain text.")
            extracted = raw.decode("utf-8", errors="replace")

        if "<html" in extracted[:1000].lower() or "<!doctype" in extracted[:1000].lower():
            parser = SafeHTMLText()
            parser.feed(extracted)
            text = parser.get_text()
        else:
            text = extracted.replace("\r\n", "\n").replace("\r", "\n")

        # Scrub password values before account-list parsing. Competition
        # READMEs may place a username and password in adjacent HTML cells;
        # dropping the value line also prevents it being mistaken for a
        # second username by the generic list parser.
        scrubbed_lines: list[str] = []
        redact_next_nonempty = False
        for line in text.splitlines():
            if re.match(r"(?i)^\s*password\s*:.*\S.*$", line):
                scrubbed_lines.append("Password: [REDACTED]")
                redact_next_nonempty = False
            elif re.match(r"(?i)^\s*password\s*:?\s*$", line):
                scrubbed_lines.append("Password: [REDACTED]")
                redact_next_nonempty = True
            elif redact_next_nonempty and line.strip():
                scrubbed_lines.append("[REDACTED]")
                redact_next_nonempty = False
            else:
                scrubbed_lines.append(line)
        text = "\n".join(scrubbed_lines)

        profile = cls(source=path.resolve(), text=text)
        profile.parsed_nonempty = bool(text.strip())
        profile._parse()
        # Do not retain README text. Some competition READMEs contain account
        # passwords in HTML tables or adjacent cells, where line-based
        # redaction is unreliable. All needed policy values have been parsed.
        profile.text = ""
        return profile

    def _parse_user_list(self, block: str) -> set[str]:
        names: set[str] = set()
        for line in block.splitlines():
            line = line.strip().lstrip("*- ").strip()
            line = re.sub(r"^\d+[.)]\s*", "", line)
            # Password rows are deliberately ignored; no password value is stored or printed.
            if re.match(r"(?i)^password\s*:", line):
                continue
            match = re.fullmatch(
                r"[*-]?\s*([a-z_][a-z0-9_.-]*)(?:\s+\([^)]*\))?(?:\s*:\s*.*)?",
                line, re.I)
            if match:
                names.add(match.group(1))
        return names

    def _parse(self) -> None:
        lower = self.text.lower()
        self.debian_major = None
        m = re.search(r"company policy to use only\s+debian\s+(\d+)", self.text, re.I)
        if not m:
            m = re.search(r"\bdebian\s+(\d+)\b", self.text, re.I)
        if m:
            try:
                self.debian_major = int(m.group(1))
            except ValueError:
                pass

        admin_heading = re.search(r"(?im)^[ \t]*Authorized Administrators[ \t]*:?[ \t]*$", self.text)
        user_heading = re.search(r"(?im)^[ \t]*Authorized Users[ \t]*:?[ \t]*$", self.text)
        section_end = re.compile(
            r"(?im)^[ \t]*(?:Competition Guidelines|Critical Services|Required Software|Prohibited Software|Authorized Administrators|Authorized Users)[ \t]*:?[ \t]*$"
        )
        admin_block = ""
        user_block = ""
        if admin_heading:
            admin_end_candidates = [m.start() for m in (user_heading, section_end.search(self.text, admin_heading.end())) if m and m.start() > admin_heading.end()]
            admin_end = min(admin_end_candidates) if admin_end_candidates else len(self.text)
            admin_block = self.text[admin_heading.end():admin_end]
        if user_heading:
            user_end_match = section_end.search(self.text, user_heading.end())
            user_end = user_end_match.start() if user_end_match else len(self.text)
            user_block = self.text[user_heading.end():user_end]
        if admin_heading or user_heading:
            self.admins = self._parse_user_list(admin_block)
            self.users = self._parse_user_list(user_block)
            self.account_section_found = bool(self.admins or self.users)

        # Capture service identifiers from the README, not from image-specific
        # usernames or a fixed list of service names. If a README expresses a
        # critical service as prose rather than a list, recognize that too.
        critical_heading = re.search(r"(?im)^[ \t]*Critical Services[ \t]*:?[ \t]*$", self.text)
        critical_block = ""
        if critical_heading:
            critical_end_match = section_end.search(self.text, critical_heading.end())
            before_changes = re.search(r"(?i)Before you make any changes", self.text[critical_heading.end():])
            end_candidates = [m.start() for m in (critical_end_match,) if m]
            if before_changes:
                end_candidates.append(critical_heading.end() + before_changes.start())
            critical_end = min(end_candidates) if end_candidates else len(self.text)
            critical_block = self.text[critical_heading.end():critical_end]
        if critical_block:
            for line in critical_block.splitlines():
                line = line.strip().lstrip("-*• ").strip()
                line = re.sub(r"\s+#.*$", "", line)
                for candidate in re.split(r"[,;]", line):
                    candidate = candidate.strip().strip(".:").strip()
                    if not candidate or candidate.casefold() in {"none", "n/a", "na", "not applicable", "none listed", "not specified"}:
                        continue
                    # Support both systemd unit identifiers and common
                    # human-readable labels used in HTML competition READMEs.
                    if re.search(r"\b(open)?ssh(?:d)?(?: server| daemon)?\b", candidate, re.I):
                        self.critical_services.add("sshd")
                    elif re.search(r"\b(apache2?|httpd)(?: web)?(?: server| daemon)?\b", candidate, re.I):
                        self.critical_services.add("apache2")
                    elif re.search(r"\b(vsftpd|ftp)(?: server| daemon)?\b", candidate, re.I):
                        self.critical_services.add("vsftpd")
                    else:
                        candidate = re.sub(r"\.service$", "", candidate, flags=re.I)
                        if re.fullmatch(r"[A-Za-z0-9_.@-]+", candidate):
                            self.critical_services.add(candidate.lower())
            # A heading with no parsed service names is not enough evidence
            # to declare unlisted services safe to disable.
            self.critical_services_section_found = bool(self.critical_services)
        for match in re.finditer(r"\b([A-Za-z0-9_.@-]+)\s+is\s+(?:a\s+)?critical service\b", self.text, re.I):
            self.critical_services.add(match.group(1).lower().removesuffix(".service"))
            self.critical_services_section_found = True

        # Extract named requirements from natural-language policy sentences.
        # These values vary by image; only explicit matches are trusted.
        browser = re.search(
            r"default web browser.{0,220}?\b(?:should be|must be|is)\b\s+(?:the\s+)?(?:latest\s+(?:official\s+)?stable\s+version\s+of\s+)?([A-Za-z][A-Za-z0-9+_-]*)",
            self.text, re.I | re.S)
        if browser:
            self.browser_name = browser.group(1).strip()
            self.required_software.add(self.browser_name)

        firewall = re.search(
            r"(?:only\s+)?(?:company\s+)?approved firewall.{0,160}?\b(?:is|must be|should be)\b\s+(?:the\s+)?([A-Za-z][A-Za-z0-9+_-]*)",
            self.text, re.I | re.S)
        if firewall:
            self.firewall_name = firewall.group(1).strip()
            self.required_software.add(self.firewall_name)

        display = re.search(
            r"display manager.{0,160}?\b(?:remain set to|must remain|should remain set to|must be)\b\s+(?:the\s+)?([A-Za-z][A-Za-z0-9+_-]*)",
            self.text, re.I | re.S)
        if display:
            self.display_manager_name = display.group(1).strip()
            self.required_software.add(self.display_manager_name)

        # Support explicit software lists in other competition README formats.
        self.required_software.update(self._parse_named_section(
            r"(?:Required|Authorized|Approved)\s+(?:Software|Applications|Programs)",
            (r"Prohibited\s+(?:Software|Applications|Programs)", r"Critical Services", r"Competition Guidelines", r"Authorized Administrators")))
        self.prohibited_software.update(self._parse_named_section(
            r"Prohibited\s+(?:Software|Applications|Programs)",
            (r"Critical Services", r"Competition Guidelines", r"Authorized Administrators", r"Required\s+(?:Software|Applications|Programs)")))

        # Normalize common component booleans from the values just parsed.
        required_norm = {re.sub(r"[^a-z0-9]+", "", item.casefold()) for item in self.required_software}
        self.chromium_required = bool(self.browser_name and self.browser_name.casefold() == "chromium") or "chromium" in required_norm
        self.ufw_required = bool(self.firewall_name and self.firewall_name.casefold() == "ufw") or "ufw" in required_norm
        self.lightdm_required = bool(self.display_manager_name and self.display_manager_name.casefold() == "lightdm") or "lightdm" in required_norm
        ssh_services = {"sshd", "ssh", "openssh-server", "ssh.service", "sshd.service"}
        self.ssh_required = bool(re.search(r"authorized users must be able to log in remotely using\s+ssh", self.text, re.I)) or bool(self.critical_services & ssh_services)
        self.root_login_forbidden = bool(re.search(r"never let users log in as root|root (?:login|logins) (?:is|are|must be) disabled|do not allow root login", self.text, re.I))
        self.protect_ccs = bool(re.search(r"do not stop or disable the ccs client service or process", self.text, re.I))
        self.protect_authorized_accounts = bool(re.search(r"do not remove any authorized users or their home directories", self.text, re.I))
        self.official_business_only = bool(re.search(r"(?:for )?official business use only|official use only", self.text, re.I))
        self.only_authorized_users = bool(re.search(r"(?:for official business use only by authorized users|only authorized (?:human )?users|only by authorized users)", self.text, re.I))
        self.no_time_changes = bool(re.search(r"do not change the time zone, date, or time", self.text, re.I))
        lower_norm = lower.replace("���", " ")
        self.forensics_warning = ("forensics questions" in lower_norm and "thoroughly before modifying" in lower_norm)
        self.unique_identifier_warning = "unique identifier" in lower_norm and "cyberpatriot set unique identifier" in lower_norm
        self.nonwork_media_prohibited = bool(re.search(r"non[- ]work related media.{0,180}prohibited", self.text, re.I | re.S))
        self.hacking_tools_prohibited = bool(re.search(r"hacking tools.{0,120}prohibited", self.text, re.I | re.S))

    def _parse_named_section(self, heading_pattern: str, stop_patterns: tuple[str, ...]) -> set[str]:
        """Read plain item names beneath a named README section; fail closed."""
        heading = re.search(r"(?im)^[ \t]*(?:" + heading_pattern + r")[ \t]*:?[ \t]*$", self.text)
        if not heading:
            return set()
        tail = self.text[heading.end():]
        stops = [re.search(r"(?im)^[ \t]*(?:" + pattern + r")[ \t]*:?[ \t]*$", tail) for pattern in stop_patterns]
        stops = [m.start() for m in stops if m]
        if stops:
            tail = tail[:min(stops)]
        result: set[str] = set()
        for line in tail.splitlines():
            line = line.strip().lstrip("-*• ").strip()
            line = re.sub(r"^\d+[.)]\s*", "", line)
            line = re.sub(r"\s*\([^)]*\)\s*$", "", line)
            line = line.rstrip(".;:, ")
            if re.fullmatch(r"[A-Za-z][A-Za-z0-9 .+_()/-]{0,63}", line):
                result.add(line)
        return result


def run_cmd(args: list[str], *, check: bool = False, capture: bool = True, timeout: int = 180) -> subprocess.CompletedProcess:
    try:
        cp = subprocess.run(
            args,
            text=True,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.STDOUT if capture else None,
            check=False,
            timeout=timeout,
            env={**os.environ, "LC_ALL": "C"},
        )
    except FileNotFoundError:
        return subprocess.CompletedProcess(args, 127, "Command not found: " + args[0] if capture else None, None)
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout or ""
        if isinstance(output, bytes):
            output = output.decode(errors="replace")
        return subprocess.CompletedProcess(args, 124, f"Timed out after {timeout}s\n{output}" if capture else None, None)
    if check and cp.returncode != 0:
        raise subprocess.CalledProcessError(cp.returncode, args, cp.stdout)
    return cp


def command_exists(name: str) -> bool:
    return shutil.which(name) is not None


def ask(question: str, *, default_no: bool = True) -> bool:
    suffix = "[y/N]" if default_no else "[Y/n]"
    while True:
        try:
            answer = input(f"{question} {suffix} ").strip().lower()
        except EOFError:
            return False
        if not answer:
            return not default_no
        if answer in {"y", "yes"}:
            return True
        if answer in {"n", "no"}:
            return False
        print("Please answer yes or no.")


def print_section(title: str) -> None:
    print("\n" + "=" * 76)
    print(title)
    print("=" * 76)


class Hardener:
    def __init__(self, profile: ReadmeProfile, args: argparse.Namespace) -> None:
        self.profile = profile
        self.args = args
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        base = Path(args.backup_dir) if args.backup_dir else Path("/var/backups") / f"cyberpatriot-hardening-{stamp}"
        self.backup_dir = base
        self.log_path = self.backup_dir / "actions.log"
        self.logging_ready = False
        self.apt_updated = False
        self.apt_update_ok = False
        self.protected_users = set(profile.authorized)
        self.current_user = os.environ.get("SUDO_USER") or os.environ.get("USER") or ""
        self.autologin_users = self._detect_autologin_users()
        if self.current_user:
            self.protected_users.add(self.current_user)
        self.protected_users.update(self.autologin_users)

    def start_backup(self) -> None:
        if self.args.audit_only:
            return
        self.backup_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
        os.chmod(self.backup_dir, 0o700)
        logging.basicConfig(filename=self.log_path, level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
        self.logging_ready = True

    def log(self, message: str) -> None:
        print(message)
        logging.info(message)

    def warn(self, message: str) -> None:
        print("[!] " + message)
        logging.warning(message)

    def require_exact_confirmation(self, phrase: str, purpose: str) -> bool:
        print(f"This is a higher-impact action: {purpose}")
        try:
            entered = input(f"Type exactly '{phrase}' to continue: ").strip()
        except EOFError:
            entered = ""
        if entered != phrase:
            print("Exact confirmation did not match; action skipped.")
            return False
        return True

    def backup_account_databases(self) -> None:
        """Save account databases before modifying users or group membership."""
        for item in ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"):
            self.backup_file(Path(item))

    def _detect_autologin_users(self) -> set[str]:
        result: set[str] = set()
        candidates = [Path("/etc/lightdm/lightdm.conf"), Path("/etc/lightdm/lightdm.conf.d")]
        for item in candidates:
            if item.is_file():
                try:
                    data = item.read_text(errors="replace")
                    result.update(re.findall(r"(?im)^\s*autologin-user\s*=\s*([a-z_][a-z0-9_.-]*)", data))
                except OSError:
                    pass
            elif item.is_dir():
                for file in item.glob("*.conf"):
                    try:
                        data = file.read_text(errors="replace")
                        result.update(re.findall(r"(?im)^\s*autologin-user\s*=\s*([a-z_][a-z0-9_.-]*)", data))
                    except OSError:
                        continue
        return result

    def backup_file(self, path: Path) -> None:
        """Back up the original once, including recording files that did not exist."""
        path = Path(path)
        rel = Path(str(path).lstrip("/"))
        dest = self.backup_dir / "original-files" / rel
        marker = dest.parent / (dest.name + ".__ABSENT__")
        if dest.exists() or dest.is_symlink() or marker.exists():
            return
        dest.parent.mkdir(parents=True, exist_ok=True)
        if path.is_symlink():
            os.symlink(os.readlink(path), dest)
        elif path.exists():
            shutil.copy2(path, dest)
        else:
            marker.write_text("This file did not exist before this run.\n")

    def write_atomic(self, path: Path, content: str) -> None:
        path = Path(path)
        if path.is_symlink():
            raise RuntimeError(f"Refusing to replace symlinked configuration file: {path}")
        self.backup_file(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        old_stat = None
        if path.exists():
            old_stat = path.stat()
        fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            if old_stat:
                os.chmod(temp_name, stat.S_IMODE(old_stat.st_mode))
                try:
                    os.chown(temp_name, old_stat.st_uid, old_stat.st_gid)
                except PermissionError:
                    pass
            else:
                os.chmod(temp_name, 0o644)
            os.replace(temp_name, path)
        finally:
            if os.path.exists(temp_name):
                os.unlink(temp_name)
        self.log(f"Updated configuration: {path}")

    def snapshot(self) -> None:
        if self.args.audit_only:
            print("Audit-only mode: baseline output is not written to disk.")
            return
        out = self.backup_dir / "baseline.txt"
        sections = [
            ("OS", ["cat", "/etc/os-release"]),
            ("KERNEL", ["uname", "-a"]),
            ("USERS", ["getent", "passwd"]),
            ("GROUPS", ["getent", "group"]),
            ("ACTIVE SERVICES", ["systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--no-legend"]),
            ("UNIT FILES", ["systemctl", "list-unit-files", "--type=service", "--no-pager"]),
            ("LISTENING PORTS", ["ss", "-tulpen"]),
            ("UFW", ["ufw", "status", "verbose"]),
            ("INSTALLED PACKAGES", ["dpkg-query", "-W", "-f=${binary:Package} ${Version} ${db:Status-Abbrev}\\n"]),
        ]
        lines = [f"Baseline captured: {datetime.now().isoformat(timespec='seconds')}", f"README: {self.profile.source}"]
        for title, cmd in sections:
            cp = run_cmd(cmd, timeout=60)
            lines += [f"\n### {title}\n", cp.stdout or f"(command unavailable or returned {cp.returncode})"]
        out.write_text("\n".join(lines), encoding="utf-8")
        os.chmod(out, 0o600)
        self.log(f"Baseline snapshot: {out}")

    def os_info(self) -> tuple[str, str]:
        info: dict[str, str] = {}
        try:
            for line in Path("/etc/os-release").read_text(errors="replace").splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    info[k] = v.strip().strip('"')
        except OSError:
            pass
        return info.get("ID", "unknown"), info.get("VERSION_CODENAME", "unknown")

    def preflight(self) -> bool:
        print_section("README profile detected")
        print(f"README: {self.profile.source}")
        print(f"Debian major version stated: {self.profile.debian_major or 'not detected'}")
        print(f"Authorized administrators ({len(self.profile.admins)}): {', '.join(sorted(self.profile.admins)) or 'NOT DETECTED'}")
        print(f"Authorized standard users ({len(self.profile.users)}): {', '.join(sorted(self.profile.users)) or 'NOT DETECTED'}")
        print(f"Critical services: {', '.join(sorted(self.profile.critical_services)) or 'NOT DETECTED'}")
        required = sorted(self.profile.required_software)
        if self.profile.ssh_required:
            required.append("SSH remote access")
        print(f"README-required software/components (parsed): {', '.join(required) or 'none confidently parsed'}")
        print(f"README-prohibited software explicitly named: {', '.join(sorted(self.profile.prohibited_software)) or 'none parsed'}")
        print("README credentials: parsed only as text; password values are ignored, not printed, and not saved.")

        system_id, codename = self.os_info()
        print(f"Current OS: ID={system_id}, codename={codename}")
        if system_id != "debian":
            self.warn("This tool is written for Debian. The current OS ID is not exactly 'debian'; no changes will be made.")
            return False
        if not self.profile.account_section_found:
            self.warn("Could not safely parse the README's authorized-user section. Account additions/removals will be disabled.")
        if not self.profile.critical_services_section_found:
            self.warn("Could not parse the README's critical-services section. No service will be disabled by this tool.")
        if self.profile.debian_major:
            actual_major = None
            try:
                ver = Path("/etc/os-release").read_text(errors="replace")
                mm = re.search(r'(?m)^VERSION_ID="?(\d+)', ver)
                actual_major = int(mm.group(1)) if mm else None
            except OSError:
                pass
            if actual_major is not None and actual_major != self.profile.debian_major:
                self.warn(f"README expects Debian {self.profile.debian_major}, but this machine reports Debian {actual_major}. The README may belong to a different image; refusing all system changes.")
                self.release_mismatch = True
                return False
            else:
                self.release_mismatch = False
        else:
            self.release_mismatch = False

        if self.profile.unique_identifier_warning:
            print("\nIMPORTANT: The README says this VM requires a valid CyberPatriot Unique Identifier.")
            if not ask("Have you entered/verified the VM's Unique Identifier?", default_no=True):
                print("Stopping without making changes. Set the Unique Identifier first.")
                return False
        if self.profile.forensics_warning:
            print("\nIMPORTANT: Read and answer every forensics question on the VM desktop BEFORE changing anything.")
            if not ask("Have you finished reviewing the forensics questions and saved the answers you need?", default_no=True):
                print("Stopping without making changes. Review the forensics questions first.")
                return False
        if not ask("Continue to the read-only audit and individually approved hardening steps?", default_no=True):
            return False
        return True

    def account_data(self) -> tuple[list[pwd.struct_passwd], set[str], set[str], int]:
        all_users = pwd.getpwall()
        try:
            defs = Path("/etc/login.defs").read_text(errors="replace")
            m = re.search(r"(?m)^\s*UID_MIN\s+(\d+)", defs)
            uid_min = int(m.group(1)) if m else 1000
        except OSError:
            uid_min = 1000
        human = [u for u in all_users if u.pw_uid >= uid_min and u.pw_name not in {"nobody"} and u.pw_shell not in {"/usr/sbin/nologin", "/sbin/nologin", "/bin/false"}]
        try:
            sudo_group = grp.getgrnam("sudo")
            sudo_members = set(sudo_group.gr_mem)
            for u in all_users:
                if u.pw_gid == sudo_group.gr_gid:
                    sudo_members.add(u.pw_name)
        except KeyError:
            sudo_members = set()
        return human, sudo_members, {u.pw_name for u in all_users}, uid_min

    def active_user_processes(self, username: str) -> bool:
        cp = run_cmd(["pgrep", "-u", username], timeout=10)
        return cp.returncode == 0 and bool((cp.stdout or "").strip())

    def audit_accounts(self) -> None:
        print_section("Account audit — based on this README only")
        if not self.profile.account_section_found:
            print("Skipped: no reliable README user allowlist was parsed.")
            return
        human, sudo_members, all_names, uid_min = self.account_data()
        missing = sorted(self.profile.authorized - all_names)
        if missing:
            self.warn("README-authorized accounts missing on this system (not created automatically): " + ", ".join(missing))
        else:
            print("All README-authorized accounts currently exist.")
        print("\nPassword-state audit (status only; no hashes or password values are displayed):")
        for name in sorted(self.profile.authorized & all_names):
            status = run_cmd(["passwd", "-S", name], timeout=10)
            fields = (status.stdout or "").split()
            state = fields[1] if len(fields) >= 2 else "unknown"
            label = {"P": "password set", "L": "password locked", "NP": "NO PASSWORD SET"}.get(state, state)
            print(f"  - {name}: {label}")
            if state == "NP":
                self.warn(f"Authorized account {name} has no password set. This is not changed automatically; use passwd after confirming the account is not the auto-login account.")
        print(f"UID_MIN: {uid_min}")
        unknown = [u for u in human if u.pw_name not in self.profile.authorized]
        if unknown:
            print("Other human-login accounts found (each requires separate review; home directories will not be removed):")
            for u in sorted(unknown, key=lambda x: x.pw_name):
                state = "has active processes" if self.active_user_processes(u.pw_name) else "no active process detected"
                print(f"  - {u.pw_name} (UID {u.pw_uid}, home {u.pw_dir}, shell {u.pw_shell}; {state})")
        else:
            print("No additional human-login accounts detected beyond the README allowlist.")
        extras_sudo = sorted(sudo_members - self.profile.admins)
        missing_sudo = sorted(self.profile.admins - sudo_members)
        print("\nSudo-group review:")
        print("  README administrators in sudo: " + (", ".join(sorted(self.profile.admins & sudo_members)) or "none"))
        print("  README standard/other users in sudo: " + (", ".join(extras_sudo) or "none"))
        print("  README administrators missing sudo: " + (", ".join(missing_sudo) or "none"))
        if self.autologin_users:
            print("Detected LightDM autologin account(s), protected from account removal: " + ", ".join(sorted(self.autologin_users)))

    def create_missing_authorized_accounts(self) -> None:
        """Offer individual creation of only the missing README-listed users."""
        if not self.profile.account_section_found or self.args.audit_only:
            return
        _, _, all_names, _ = self.account_data()
        missing = sorted(self.profile.authorized - all_names)
        if not missing:
            print("All README-authorized accounts already exist; no user creation is needed.")
            return
        print_section("Missing README-authorized accounts")
        for name in missing:
            role = "administrator" if name in self.profile.admins else "standard user"
            print(f"\nProposed account creation: {name} ({role}).")
            print("This creates the account and its normal home directory. It does not copy or reuse any README password.")
            if not ask(f"Create this missing README-authorized account '{name}'?", default_no=True):
                continue
            try:
                password = getpass.getpass(f"Set a new password for {name} (12+ characters; do not reuse README credentials): ")
                confirmation = getpass.getpass("Re-enter the new password: ")
            except (EOFError, KeyboardInterrupt):
                print("Password entry cancelled; account was not created.")
                continue
            if len(password) < 12:
                self.warn(f"Password for {name} is shorter than 12 characters; account was not created.")
                password = confirmation = ""
                continue
            if password != confirmation:
                self.warn(f"Password confirmation did not match; account {name} was not created.")
                password = confirmation = ""
                continue
            # Names are sourced from the README parser and validated again
            # before being passed as an argv item (never through a shell).
            if not re.fullmatch(r"[a-z_][a-z0-9_.-]*", name):
                self.warn(f"Parsed account name {name!r} is not a safe Unix login name; skipping it.")
                password = confirmation = ""
                continue
            self.backup_account_databases()
            created = run_cmd(["adduser", "--disabled-password", "--gecos", "", name], capture=False, timeout=90)
            if created.returncode != 0:
                self.warn(f"Could not create account {name}; no password was set.")
                password = confirmation = ""
                continue
            try:
                # Never pass a password through argv, shell history, the log,
                # or the process command line. chpasswd reads stdin.
                result = subprocess.run(
                    ["chpasswd"], input=f"{name}:{password}\n", text=True,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    check=False, timeout=30, env={**os.environ, "LC_ALL": "C"},
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                result = None
                self.warn(f"Could not set a password for {name}: {exc}. The newly created account should remain locked; verify it manually.")
            finally:
                password = confirmation = ""
            if result is None or result.returncode != 0:
                run_cmd(["passwd", "-l", name], timeout=20)
                if result is not None and result.stdout:
                    print(result.stdout)
                self.warn(f"Account {name} exists but password setting failed; a lock was attempted. Verify before use.")
                continue
            self.log(f"Created README-authorized {role} account {name}; password supplied interactively and not logged.")

    def manage_sudo_membership(self) -> None:
        if not self.profile.account_section_found or self.args.audit_only:
            return
        human, sudo_members, all_names, _ = self.account_data()
        # Add only README-authorized administrators, after showing one exact account per prompt.
        for name in sorted(self.profile.admins - sudo_members):
            if name not in all_names:
                continue
            print(f"\nProposed change: add README-authorized administrator '{name}' to Debian's 'sudo' group.")
            if ask("Approve this one group change?", default_no=True):
                self.backup_account_databases()
                cp = run_cmd(["usermod", "-aG", "sudo", name], timeout=30)
                self.log(cp.stdout or f"usermod -aG sudo {name}: exit {cp.returncode}")
                if cp.returncode != 0: self.warn(f"Could not add {name} to sudo.")
        # Standard users should not have sudo access unless they are also listed as administrators.
        for name in sorted(sudo_members - self.profile.admins):
            if name in self.autologin_users:
                self.warn(f"Not changing sudo membership for detected auto-login account {name}; inspect manually.")
                continue
            if name == self.current_user:
                self.warn(f"Not removing sudo from the currently logged-in operator account {name}; use a second authorized admin session to review this manually.")
                continue
            if name not in self.profile.authorized and not any(u.pw_name == name for u in human):
                continue
            print(f"\nProposed change: remove '{name}' from the 'sudo' group because the README does not list this account as an administrator.")
            if ask("Approve this one group change?", default_no=True):
                self.backup_account_databases()
                cp = run_cmd(["gpasswd", "-d", name, "sudo"], timeout=30)
                self.log(cp.stdout or f"gpasswd -d {name} sudo: exit {cp.returncode}")
                if cp.returncode != 0: self.warn(f"Could not remove {name} from sudo.")

    def remove_unapproved_accounts(self) -> None:
        if not self.profile.account_section_found or self.args.audit_only:
            return
        human, _, _, _ = self.account_data()
        if not self.profile.only_authorized_users:
            print("The README does not clearly state that only its listed users may have human accounts; no account removals will be proposed.")
            return
        candidates = [u for u in human if u.pw_name not in self.profile.authorized]
        for user in sorted(candidates, key=lambda x: x.pw_name):
            name = user.pw_name
            reasons = []
            if name in self.autologin_users: reasons.append("LightDM auto-login account")
            if name == self.current_user: reasons.append("currently logged-in operator")
            if self.active_user_processes(name): reasons.append("has active processes")
            if reasons:
                self.warn(f"Skipping account {name}: " + ", ".join(reasons))
                continue
            print(f"\nProposed account removal: {name} (UID {user.pw_uid}, home {user.pw_dir}).")
            print("This will remove only the account entry. The home directory and files will be preserved.")
            if ask("Remove this non-README human account?", default_no=True):
                if not self.require_exact_confirmation(f"REMOVE {name}", f"remove the account entry for {name}; its home directory will be preserved"):
                    continue
                self.backup_account_databases()
                cp = run_cmd(["deluser", name], timeout=60)
                self.log(cp.stdout or f"deluser {name}: exit {cp.returncode}")
                if cp.returncode != 0:
                    self.warn(f"deluser failed for {name}; no home-directory deletion was requested.")

    def change_login_min_days(self) -> None:
        if self.args.audit_only:
            return
        path = Path("/etc/login.defs")
        if not path.exists():
            self.warn("/etc/login.defs is missing; skipping minimum password age.")
            return
        original = path.read_text(errors="replace")
        matches = re.findall(r"(?m)^\s*PASS_MIN_DAYS\s+(\d+)\s*(?:#.*)?$", original)
        if len(matches) > 1:
            self.warn("Multiple active PASS_MIN_DAYS entries found; not modifying ambiguous configuration.")
            return
        desired = "PASS_MIN_DAYS   7"
        if len(matches) == 1 and int(matches[0]) >= 7:
            print(f"PASS_MIN_DAYS is already {matches[0]} (7 or stricter); no change needed.")
            return
        print("\nProposed change: set the default PASS_MIN_DAYS value in /etc/login.defs to 7.")
        print("Note: login.defs controls defaults for newly created accounts; it does not update existing users' chage values.")
        if not ask("Approve this configuration change?", default_no=True):
            return
        if matches:
            updated = re.sub(r"(?m)^\s*PASS_MIN_DAYS\s+\d+\s*(?:#.*)?$", desired, original, count=1)
        else:
            updated = original.rstrip() + "\n\n# CyberPatriot hardening: minimum days between password changes\n" + desired + "\n"
        self.write_atomic(path, updated)

    def ensure_apt_update(self) -> bool:
        if self.apt_updated:
            return self.apt_update_ok
        self.apt_updated = True
        print("\nAPT package-list refresh downloads repository metadata; it does not upgrade or remove installed packages.")
        if not ask("Run 'apt-get update' now?", default_no=True):
            self.apt_update_ok = False
            return False
        cp = run_cmd(["apt-get", "update"], capture=False, timeout=900)
        self.apt_update_ok = cp.returncode == 0
        if self.apt_update_ok:
            self.log("APT package metadata refreshed successfully.")
        else:
            self.warn(f"apt-get update failed with exit code {cp.returncode}; package install/upgrade tasks will be skipped.")
        return self.apt_update_ok

    def install_packages(self, packages: list[str], purpose: str) -> bool:
        missing = [p for p in packages if not self.package_installed(p)]
        if not missing:
            return True
        if self.release_mismatch:
            self.warn("Skipping package installation because README Debian version does not match this system.")
            return False
        print(f"\nProposed package install for {purpose}: {', '.join(missing)}")
        print("APT will show dependencies and request confirmation; no '-y' or automatic removal is used.")
        if not ask("Approve this package installation?", default_no=True):
            return False
        if not self.ensure_apt_update():
            return False
        cp = run_cmd(["apt-get", "install", *missing], capture=False, timeout=1200)
        if cp.returncode != 0:
            self.warn(f"Package installation failed (exit {cp.returncode}).")
            return False
        self.log("Installed packages: " + ", ".join(missing))
        return True

    def package_installed(self, package: str) -> bool:
        cp = run_cmd(["dpkg-query", "-W", "-f=${db:Status-Abbrev}", package], timeout=15)
        return cp.returncode == 0 and bool((cp.stdout or "").strip().startswith("ii"))

    def configure_pwquality(self) -> None:
        if self.args.audit_only:
            return
        path = Path("/etc/pam.d/common-password")
        if not path.exists():
            self.warn("/etc/pam.d/common-password not found; skipping password-quality policy.")
            return
        text = path.read_text(errors="replace")
        active = [line for line in text.splitlines() if re.match(r"^\s*password\s+", line) and not line.lstrip().startswith("#") and "pam_pwquality.so" in line]
        if not active:
            # Preserve the pre-install PAM file in case the package's
            # maintainer scripts or triggers alter the active stack.
            self.backup_file(path)
            if not self.install_packages(["libpam-pwquality"], "minimum password length policy"):
                self.warn("libpam-pwquality was not installed; no PAM file was changed.")
                return
            text = path.read_text(errors="replace")
            active = [line for line in text.splitlines() if re.match(r"^\s*password\s+", line) and not line.lstrip().startswith("#") and "pam_pwquality.so" in line]
        if not active:
            self.warn("No active pam_pwquality.so line exists after package install. Not inserting a PAM module or changing stack order automatically.")
            return
        updated_lines = []
        changed = False
        for line in text.splitlines():
            if re.match(r"^\s*password\s+", line) and not line.lstrip().startswith("#") and "pam_pwquality.so" in line:
                match = re.search(r"\bminlen=(\d+)\b", line)
                if match:
                    if int(match.group(1)) < 12:
                        line = re.sub(r"\bminlen=\d+\b", "minlen=12", line)
                        changed = True
                else:
                    line = line.rstrip() + " minlen=12"
                    changed = True
            updated_lines.append(line)
        if not changed:
            print("An active pam_pwquality.so rule already enforces minlen=12 or higher.")
            return
        print("\nProposed PAM change: add/raise 'minlen=12' on the existing active pam_pwquality.so password rule.")
        print("Only the existing module line will be edited; PAM module ordering will not be changed.")
        if ask("Approve this PAM password-length change?", default_no=True):
            self.write_atomic(path, "\n".join(updated_lines) + ("\n" if text.endswith("\n") else ""))

    def remove_nullok(self) -> None:
        if self.args.audit_only:
            return
        path = Path("/etc/pam.d/common-auth")
        if not path.exists():
            self.warn("/etc/pam.d/common-auth not found; skipping null-password check.")
            return
        text = path.read_text(errors="replace")
        hits = [line for line in text.splitlines() if not line.lstrip().startswith("#") and re.match(r"^\s*auth\s+", line) and "pam_unix.so" in line and re.search(r"(?<!\S)nullok(?!\S)", line)]
        if not hits:
            print("No active pam_unix.so nullok option detected in common-auth.")
            return
        print("\nActive common-auth line(s) containing nullok:")
        for line in hits:
            print("  " + line)
        print("Proposed change: remove only the 'nullok' option token; all other PAM control flags/options remain unchanged.")
        if ask("Approve removal of nullok?", default_no=True):
            out = []
            for line in text.splitlines():
                if not line.lstrip().startswith("#") and re.match(r"^\s*auth\s+", line) and "pam_unix.so" in line:
                    line = re.sub(r"(?<!\S)nullok(?!\S)", "", line)
                    line = re.sub(r"[ \t]{2,}", " ", line).rstrip()
                out.append(line)
            self.write_atomic(path, "\n".join(out) + ("\n" if text.endswith("\n") else ""))

    def sysctl_current(self, key: str) -> str | None:
        cp = run_cmd(["sysctl", "-n", key], timeout=15)
        if cp.returncode == 0:
            return (cp.stdout or "").strip()
        return None

    def sysctl_config_text(self, key: str, value: str) -> tuple[str, Path]:
        """Return merged content for our dedicated sysctl drop-in and its path."""
        path = Path("/etc/sysctl.d/99zz-cyberpatriot-hardening.conf")
        original = path.read_text(errors="replace") if path.exists() else ""
        output: list[str] = []
        found = False
        for line in original.splitlines():
            match = re.match(r"^\s*" + re.escape(key) + r"\s*=\s*[^#;]+", line)
            if match:
                if not found:
                    output.append(f"{key} = {value}")
                    found = True
                else:
                    output.append("# duplicate disabled by CyberPatriot hardener: " + line)
            else:
                output.append(line)
        if not found:
            if output and output[-1].strip():
                output.append("")
            output.append(f"{key} = {value}")
        return "\n".join(output).rstrip() + "\n", path

    def set_sysctl_safely(self, key: str, value: str, explanation: str, *, typed_confirmation: str | None = None) -> None:
        if self.args.audit_only:
            return
        current = self.sysctl_current(key)
        if current is None:
            self.warn(f"Kernel setting {key} is unavailable; skipping.")
            return
        dropin_text, path = self.sysctl_config_text(key, value)
        old_text = path.read_text(errors="replace") if path.exists() else None
        if current == value and old_text == dropin_text:
            print(f"{key} is already {value} at runtime and persistently configured; no change needed.")
            return
        if current == value:
            print(f"{key} is already {value} at runtime; this step would only ensure the setting persists after reboot.")
        print(f"\nProposed persistent kernel setting: {key} = {value}")
        print(explanation)
        if typed_confirmation:
            print("This is a higher-risk networking change. It requires an exact phrase, not just 'yes'.")
            try:
                entered = input(f"Type exactly '{typed_confirmation}' to continue: ").strip()
            except EOFError:
                entered = ""
            if entered != typed_confirmation:
                print(f"Skipped {key}; exact confirmation was not entered.")
                return
        elif not ask(f"Approve setting {key} = {value}?", default_no=True):
            return

        if old_text == dropin_text:
            print(f"{path} already contains the requested setting.")
        else:
            self.write_atomic(path, dropin_text)
        # Apply only this file, rather than reloading every kernel sysctl on the host.
        cp = run_cmd(["sysctl", "-p", str(path)], timeout=30)
        actual = self.sysctl_current(key)
        if cp.returncode != 0 or actual != value:
            self.warn(f"Could not verify {key}={value}; restoring the previous drop-in and runtime value.")
            if old_text is None:
                try: path.unlink(missing_ok=True)
                except OSError: pass
            else:
                # Restore only the file we just edited. Preserve the backup already made above.
                fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.restore.", dir=str(path.parent))
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as handle:
                        handle.write(old_text)
                    os.chmod(temp_name, 0o644)
                    os.replace(temp_name, path)
                finally:
                    if os.path.exists(temp_name): os.unlink(temp_name)
            if current is not None:
                run_cmd(["sysctl", "-w", f"{key}={current}"], timeout=15)
            return
        self.log(f"Applied and verified persistent sysctl {key}={value}.")

    def configure_sysctl(self) -> None:
        print_section("Kernel network settings from the practice answer key")
        current_sync = self.sysctl_current("net.ipv4.tcp_syncookies")
        print(f"Current net.ipv4.tcp_syncookies: {current_sync if current_sync is not None else 'unavailable'}")
        self.set_sysctl_safely(
            "net.ipv4.tcp_syncookies", "1",
            "Enables TCP SYN cookies when the kernel detects a SYN-flood condition. This is normally a low-risk host hardening setting.",
        )

        current_forward = self.sysctl_current("net.ipv4.ip_forward")
        print(f"Current net.ipv4.ip_forward: {current_forward if current_forward is not None else 'unavailable'}")
        if current_forward == "0":
            print("IPv4 forwarding is already disabled.")
            return
        if current_forward is None:
            self.warn("Could not inspect IPv4 forwarding; skipping.")
            return
        # Do not silently disable forwarding when common virtual/container networking components are present.
        network_services = ("docker.service", "containerd.service", "libvirtd.service", "lxc.service", "podman.service", "incus.service")
        active_network_services = []
        for unit in network_services:
            if run_cmd(["systemctl", "is-active", unit], timeout=8).stdout.strip() == "active":
                active_network_services.append(unit)
        interfaces = []
        net_dir = Path("/sys/class/net")
        if net_dir.is_dir():
            interfaces = [p.name for p in net_dir.iterdir()]
        bridge_interfaces = [x for x in interfaces if x == "docker0" or x in {"tailscale0", "lxdbr0", "lxcbr0"} or x.startswith(("br-", "virbr", "veth", "podman", "cni", "wg", "tun", "tap"))]
        if active_network_services or bridge_interfaces:
            self.warn("IPv4 forwarding is enabled and a container/virtual-network service or bridge was detected. Not disabling it because this may break networking.")
            print("Detected services: " + (", ".join(active_network_services) or "none"))
            print("Detected interfaces: " + (", ".join(bridge_interfaces) or "none"))
            return
        self.set_sysctl_safely(
            "net.ipv4.ip_forward", "0",
            "WARNING: disabling IPv4 forwarding can break router, NAT, VPN, virtual-machine, and container networking. The README does not say this machine is a router, but inspect the network role before proceeding.",
            typed_confirmation="DISABLE IPV4 FORWARDING",
        )

    def audit_faillock(self) -> None:
        print("\nAccount lockout policy audit:")
        files = [Path("/etc/pam.d/common-auth"), Path("/etc/pam.d/common-account"), Path("/etc/security/faillock.conf")]
        found = False
        for path in files:
            if path.exists():
                data = path.read_text(errors="replace")
                if "pam_faillock.so" in data or path.name == "faillock.conf":
                    found = found or "pam_faillock.so" in data
                    print(f"  inspected {path}: {'pam_faillock reference found' if 'pam_faillock.so' in data else 'configuration file present'}")
        if not found:
            print("  No pam_faillock.so integration found in the common PAM stack.")
        print("  Not auto-applying the answer-key faillock profile recipe: PAM order differs among Debian images and a bad stack can lock out every SSH user.")
        print("  Debian's pam-auth-update manages ordered profiles and preserves local changes; validate this policy manually on a snapshot first.")

    def fix_shadow_permissions(self) -> None:
        if self.args.audit_only:
            return
        path = Path("/etc/shadow")
        if not path.exists():
            self.warn("/etc/shadow not found; skipping.")
            return
        st = path.stat()
        mode = stat.S_IMODE(st.st_mode)
        owner = pwd.getpwuid(st.st_uid).pw_name if st.st_uid in {p.pw_uid for p in pwd.getpwall()} else str(st.st_uid)
        try:
            group = grp.getgrgid(st.st_gid).gr_name
        except KeyError:
            group = str(st.st_gid)
        if st.st_uid != 0:
            self.warn(f"/etc/shadow is not owned by root (owner {owner}); not changing permissions automatically.")
            return
        if (mode & 0o027) == 0:
            print(f"/etc/shadow mode {mode:04o} is already no more permissive than the 0640 target (owner {owner}, group {group}); leaving it unchanged.")
            return
        print(f"\nProposed permission change: /etc/shadow {mode:04o} -> 0640; owner/group remain {owner}:{group}.")
        print("The script will not change ownership and will not read or display password hashes.")
        if ask("Approve chmod 0640 /etc/shadow?", default_no=True):
            self.backup_file(path)
            os.chmod(path, 0o640)
            self.log("Set /etc/shadow mode to 0640 (ownership unchanged).")

    def apt_daily_updates(self) -> None:
        if self.args.audit_only:
            return
        path = Path("/etc/apt/apt.conf.d/20auto-upgrades")
        original = path.read_text(errors="replace") if path.exists() else ""
        lines = original.splitlines()
        pattern = re.compile(r'^\s*APT::Periodic::Update-Package-Lists\s+"?([01])"?\s*;')
        found = [i for i, line in enumerate(lines) if pattern.match(line) and not line.lstrip().startswith("//") and not line.lstrip().startswith("#")]
        if len(found) > 1:
            self.warn("Multiple active APT::Periodic::Update-Package-Lists entries found; skipping ambiguous edit.")
            return
        if found and pattern.match(lines[found[0]]).group(1) == "1":
            print("Daily APT package-list checks are already enabled.")
            return
        print("\nProposed change: set APT::Periodic::Update-Package-Lists to 1 in 20auto-upgrades.")
        print("This enables daily package-list refreshes; it does not automatically install upgrades.")
        if not ask("Approve daily package-list checks?", default_no=True):
            return
        if found:
            lines[found[0]] = 'APT::Periodic::Update-Package-Lists "1";'
            updated = "\n".join(lines) + ("\n" if original.endswith("\n") else "")
        else:
            updated = original.rstrip() + ('\n' if original.strip() else '') + 'APT::Periodic::Update-Package-Lists "1";\n'
        self.write_atomic(path, updated)

    def ssh_unit(self) -> str | None:
        for unit in ("ssh.service", "sshd.service"):
            cp = run_cmd(["systemctl", "cat", unit], timeout=15)
            if cp.returncode == 0:
                return unit
        return None

    def sshd_ports(self) -> list[int]:
        candidates = ["/usr/sbin/sshd", shutil.which("sshd") or "sshd"]
        binary = next((c for c in candidates if Path(c).exists()), None)
        if not binary:
            return []
        cp = run_cmd([binary, "-T"], timeout=20)
        if cp.returncode != 0:
            return []
        ports = sorted({int(m.group(1)) for m in re.finditer(r"(?m)^port\s+(\d+)\s*$", cp.stdout or "") if 1 <= int(m.group(1)) <= 65535})
        return ports

    def ssh_service_guard(self) -> bool:
        if not (self.profile.ssh_required or any(s in {"sshd", "ssh", "openssh-server", "ssh.service", "sshd.service"} for s in self.profile.critical_services)):
            return True
        print_section("Critical SSH service check")
        unit = self.ssh_unit()
        if not unit:
            self.warn("README requires SSH, but ssh.service/sshd.service is not installed.")
            if self.args.audit_only or not ask("Install the missing README-required openssh-server package?", default_no=True):
                print("No SSH package installation was attempted. UFW will not be enabled automatically.")
                return False
            if not self.install_packages(["openssh-server"], "the README-required OpenSSH server"):
                self.warn("OpenSSH server installation was not completed; UFW enablement will be skipped.")
                return False
            unit = self.ssh_unit()
            if not unit:
                self.warn("openssh-server was installed but no ssh.service/sshd.service unit was detected. Inspect the package installation manually.")
                return False
        active = run_cmd(["systemctl", "is-active", unit]).stdout.strip()
        enabled = run_cmd(["systemctl", "is-enabled", unit]).stdout.strip()
        print(f"{unit}: active={active or 'unknown'}, enabled={enabled or 'unknown'}")
        ports = self.sshd_ports()
        print("Effective SSH TCP port(s): " + (", ".join(map(str, ports)) if ports else "could not be safely determined"))
        if active != "active" or enabled not in {"enabled", "static", "indirect", "generated"}:
            cp = run_cmd(["/usr/sbin/sshd", "-t"], timeout=20)
            if cp.returncode != 0:
                self.warn("sshd configuration validation failed; refusing to start/enable SSH. Fix SSH config manually first.")
                if cp.stdout: print(cp.stdout)
                return False
            print(f"\nREADME requires {unit} to remain enabled for remote logins.")
            if not self.args.audit_only and ask(f"Enable and start {unit}?", default_no=True):
                cp = run_cmd(["systemctl", "enable", "--now", unit], capture=False, timeout=60)
                if cp.returncode != 0:
                    self.warn(f"Could not enable/start {unit}.")
                    return False
        final_active = run_cmd(["systemctl", "is-active", unit], timeout=10).stdout.strip()
        final_enabled = run_cmd(["systemctl", "is-enabled", unit], timeout=10).stdout.strip()
        if final_active != "active" or final_enabled not in {"enabled", "static", "indirect", "generated"}:
            self.warn("SSH is not both active and enabled. UFW enablement will be skipped to avoid cutting off the README-required remote service.")
            return False
        return bool(ports)

    def enforce_root_login_policy(self) -> None:
        if self.args.audit_only or not self.profile.root_login_forbidden:
            return
        conf = Path("/etc/ssh/sshd_config")
        if not conf.exists() or not command_exists("sshd"):
            self.warn("Cannot safely set PermitRootLogin: SSH server/config is unavailable.")
            return
        # Require an existing README administrator with sudo access before disabling root SSH login.
        _, sudo_members, names, _ = self.account_data()
        admins_ready = sorted((self.profile.admins & names) & sudo_members)
        current = run_cmd(["/usr/sbin/sshd", "-T", "-C", "user=root,host=localhost,addr=127.0.0.1"], timeout=20)
        effective = re.search(r"(?m)^permitrootlogin\s+(\S+)", current.stdout or "")
        value = effective.group(1).lower() if effective else "unknown"
        print(f"\nEffective SSH PermitRootLogin setting: {value}")
        if value == "no":
            print("SSH root login is already disabled.")
            return
        if not admins_ready:
            self.warn("No existing README-authorized administrator with sudo membership was found; not disabling root SSH login to avoid lockout.")
            return
        if not run_cmd(["/usr/sbin/sshd", "-t"], timeout=20).returncode == 0:
            self.warn("Current sshd configuration does not validate; skipping root-login hardening.")
            return
        print("\nProposed SSH change: prepend 'PermitRootLogin no' to /etc/ssh/sshd_config.")
        print("This enforces the README rule without altering SSH port, password authentication, or authorized keys.")
        print("An existing authorized sudo administrator is present: " + ", ".join(admins_ready))
        if not ask("Approve disabling direct SSH root login?", default_no=True):
            return
        old = conf.read_text(errors="replace")
        marker_start = "# BEGIN CyberPatriot-managed root-login policy"
        marker_end = "# END CyberPatriot-managed root-login policy"
        block = f"{marker_start}\nPermitRootLogin no\n{marker_end}\n"
        if marker_start in old and marker_end in old:
            new = re.sub(re.escape(marker_start) + r".*?" + re.escape(marker_end) + r"\n?", block, old, flags=re.S, count=1)
        else:
            new = block + old
        self.write_atomic(conf, new)
        validation = run_cmd(["/usr/sbin/sshd", "-t"], timeout=20)
        effective_after = run_cmd(["/usr/sbin/sshd", "-T", "-C", "user=root,host=localhost,addr=127.0.0.1"], timeout=20)
        after_value = re.search(r"(?m)^permitrootlogin\s+(\S+)", effective_after.stdout or "")
        if validation.returncode != 0 or not after_value or after_value.group(1).lower() != "no":
            self.warn("SSH validation/effective-setting check failed. Restoring the original sshd_config automatically.")
            self.write_atomic(conf, old)
            return
        unit = self.ssh_unit()
        if unit and run_cmd(["systemctl", "is-active", unit]).stdout.strip() == "active":
            reload_result = run_cmd(["systemctl", "reload", unit], timeout=45)
            if reload_result.returncode != 0:
                self.warn("SSH reload failed; restoring the previous config and attempting another reload.")
                self.write_atomic(conf, old)
                run_cmd(["systemctl", "reload", unit], timeout=45)
                return
        self.log("SSH direct root login disabled; sshd -t and effective PermitRootLogin verification succeeded.")

    def listening_ports(self) -> list[tuple[str, str]]:
        cp = run_cmd(["ss", "-H", "-tuln"], timeout=15)
        found: list[tuple[str, str]] = []
        for line in (cp.stdout or "").splitlines():
            fields = line.split()
            if len(fields) >= 5:
                proto = "tcp" if fields[0].startswith("tcp") else "udp" if fields[0].startswith("udp") else fields[0]
                found.append((proto, fields[4]))
        return found

    def ufw_status(self) -> str:
        if not command_exists("ufw"):
            return "not-installed"
        cp = run_cmd(["ufw", "status", "verbose"], timeout=20)
        return cp.stdout or "unknown"

    def setup_ufw(self, ssh_safe: bool) -> None:
        if self.args.audit_only or not self.profile.ufw_required:
            return
        print_section("UFW firewall — required by README")
        competing = []
        for unit in ("firewalld.service", "nftables.service"):
            state = run_cmd(["systemctl", "is-active", unit], timeout=10).stdout.strip()
            if state == "active":
                competing.append(unit)
        if competing:
            self.warn("A competing firewall service is active (" + ", ".join(competing) + "). The script will not disable it or layer UFW on top; review the firewall configuration manually first.")
            return
        if not self.package_installed("ufw"):
            if not self.install_packages(["ufw"], "the README-required UFW firewall"):
                self.warn("UFW is required by the README but was not installed. No other firewall will be substituted.")
                return
        status = self.ufw_status()
        print(status)
        # Preserve the exact pre-edit UFW configuration/rules before any ufw
        # allow/default command is run. The backup directory is mode 0700.
        for config in (
            "/etc/ufw/user.rules", "/etc/ufw/user6.rules",
            "/etc/ufw/before.rules", "/etc/ufw/before6.rules",
            "/etc/ufw/after.rules", "/etc/ufw/after6.rules",
            "/etc/ufw/ufw.conf", "/etc/default/ufw",
        ):
            self.backup_file(Path(config))
        is_active = status.splitlines()[0].strip().lower() == "status: active" if status else False
        ssh_unit = self.ssh_unit()
        ssh_running = bool(ssh_unit and run_cmd(["systemctl", "is-active", ssh_unit], timeout=10).stdout.strip() == "active")
        ssh_ports = self.sshd_ports() if ssh_safe and (self.profile.ssh_required or ssh_running) else []
        if self.profile.ssh_required and not ssh_ports:
            self.warn("SSH is critical but no effective sshd port was determined. UFW will not be enabled automatically.")
            return
        listeners = self.listening_ports()
        print("\nCurrently listening sockets (review before default-deny incoming):")
        if listeners:
            for proto, addr in listeners:
                print(f"  {proto:4s} {addr}")
        else:
            print("  (none detected or ss unavailable)")
        if not is_active:
            print("\nThe firewall is inactive. The script will preserve existing rules and will NOT run 'ufw reset'.")
        else:
            print("\nUFW is already active. Existing rules will be preserved; only explicitly approved additions/policy edits may occur.")

        # SSH exceptions are added before default-deny and before enabling the firewall.
        existing = status.lower()
        for port in ssh_ports:
            if re.search(rf"(?m)^\s*{port}/tcp\s+allow\s+in\b", existing):
                print(f"SSH port {port}/tcp already has an allow rule.")
                continue
            if re.search(rf"(?m)^\s*{port}/tcp\s+(?:deny|reject)\s+in\b", existing):
                self.warn(f"An explicit UFW deny/reject rule already exists for SSH port {port}/tcp. The script will not append a conflicting allow rule or enable the firewall; resolve the existing rule manually first.")
                return
            reason = "the README requires remote SSH" if self.profile.ssh_required else "an SSH service is currently active and may be used for remote administration"
            print(f"\nProposed firewall rule: allow inbound TCP port {port} ({reason}).")
            if ask(f"Add UFW allow rule for SSH port {port}/tcp?", default_no=True):
                cp = run_cmd(["ufw", "allow", f"{port}/tcp", "comment", "CyberPatriot-SSH"], capture=False, timeout=45)
                if cp.returncode != 0:
                    self.warn(f"Could not add SSH allow rule for port {port}; refusing to enable UFW.")
                    return
                self.log(f"Added UFW allow rule for SSH TCP/{port}.")
            else:
                self.warn("SSH allow rule was declined; refusing to enable UFW because the README requires remote SSH.")
                return

        print("\nOptional extra allow rules: examine the listeners above. Enter comma-separated TCP/UDP port numbers only if you know they are required; press Enter for none.")
        raw_ports = ""
        try:
            raw_ports = input("Additional inbound ports required by this machine's role (example: 80/tcp,53/udp), or Enter for none: ").strip()
        except EOFError:
            raw_ports = ""
        if raw_ports:
            for item in raw_ports.split(","):
                item = item.strip().lower()
                match = re.fullmatch(r"(\d{1,5})(?:/(tcp|udp))?", item)
                if not match or not 1 <= int(match.group(1)) <= 65535:
                    self.warn(f"Ignoring invalid port specification: {item}")
                    continue
                port, proto = match.group(1), match.group(2) or "tcp"
                if ask(f"Add inbound allow rule for {port}/{proto}?", default_no=True):
                    cp = run_cmd(["ufw", "allow", f"{port}/{proto}"], capture=False, timeout=45)
                    if cp.returncode == 0: self.log(f"Added UFW allow rule {port}/{proto}.")
                    else: self.warn(f"Failed to add UFW rule {port}/{proto}.")

        # Preserve rules and the existing outbound policy. Only change inbound
        # default behavior after explicit approval; don't broaden egress access.
        print("\nProposed UFW change: default deny incoming traffic. Existing allow rules remain in place.")
        print("The current outgoing policy will be preserved. Unlisted listening services may become unreachable.")
        if not ask("Approve these UFW default policies?", default_no=True):
            self.warn("UFW policies were not changed. Firewall enablement is skipped.")
            return
        for cmd in (["ufw", "default", "deny", "incoming"],):
            cp = run_cmd(cmd, capture=False, timeout=45)
            if cp.returncode != 0:
                self.warn("Could not set UFW default policies; not proceeding to enable firewall.")
                return
            self.log("Applied UFW policy: " + " ".join(cmd[1:]))

        if not is_active:
            print("\nFinal review: UFW is about to be enabled at boot and now.")
            print("The tool has added the approved SSH port rule(s), preserved existing UFW rules, and has not used --force or reset.")
            if not ask("Enable UFW now?", default_no=True):
                print("UFW remains installed but disabled.")
                return
            cp = run_cmd(["ufw", "enable"], capture=False, timeout=60)
            if cp.returncode != 0:
                self.warn("ufw enable did not complete successfully. Inspect 'sudo ufw status verbose'.")
                return
            self.log("UFW enabled.")
        else:
            print("UFW was already enabled; no re-enable command was needed.")
        print(run_cmd(["ufw", "status", "verbose"], timeout=20).stdout or "")

    def disable_candidate_services(self) -> None:
        if self.args.audit_only:
            return
        print_section("Optional service review — never disables README-critical services")
        if not self.profile.critical_services_section_found:
            self.warn("README critical-services section was not parsed. No services will be disabled.")
            return
        critical = {s.lower().removesuffix(".service") for s in self.profile.critical_services}
        mapping = {"sshd": "ssh", "ssh": "ssh"}
        protected = {mapping.get(s, s) for s in critical}
        # CCS and scoring names are always protected regardless of parser results.
        protected.update({"ccs", "ccs-client", "cyberpatriot", "cyberpatriot-client"})
        for name in CANDIDATE_SERVICES:
            unit_name = name + ".service"
            status = run_cmd(["systemctl", "is-active", unit_name], timeout=10).stdout.strip()
            enabled = run_cmd(["systemctl", "is-enabled", unit_name], timeout=10).stdout.strip()
            if status in {"unknown", "inactive", "failed", ""} and enabled in {"unknown", "not-found", ""}:
                continue
            if name in protected or any(token in name.lower() for token in ("ccs", "cyberpatriot")):
                self.warn(f"Refusing to disable protected service {unit_name}.")
                continue
            print(f"\nAnswer-key candidate service: {unit_name} (active={status}, enabled={enabled}).")
            print("The current README does not name it as critical, but does not explicitly prohibit it either.")
            if ask(f"Disable and stop {unit_name} (without uninstalling its package)?", default_no=True):
                if not self.require_exact_confirmation(f"DISABLE {unit_name}", f"stop and disable {unit_name}; its package will remain installed"):
                    continue
                cp = run_cmd(["systemctl", "disable", "--now", unit_name], capture=False, timeout=60)
                if cp.returncode == 0: self.log(f"Disabled/stopped {unit_name}.")
                else: self.warn(f"Could not disable {unit_name}.")

    def package_list(self) -> list[str]:
        cp = run_cmd(["dpkg-query", "-W", "-f=${binary:Package}\t${db:Status-Abbrev}\n"], timeout=60)
        result = []
        for line in (cp.stdout or "").splitlines():
            fields = line.split("\t")
            if len(fields) == 2 and fields[1].startswith("ii"):
                result.append(fields[0].split(":", 1)[0])
        return sorted(set(result))

    def remove_answer_key_packages(self) -> None:
        if self.args.audit_only or self.release_mismatch:
            return
        if not (self.profile.hacking_tools_prohibited or self.profile.official_business_only or self.profile.prohibited_software):
            print("README contains no clear software restriction; skipping answer-key package candidates.")
            return
        installed = self.package_list()
        required_tokens = {re.sub(r"[^a-z0-9]+", "", item.casefold()) for item in self.profile.required_software}
        prohibited_tokens = {re.sub(r"[^a-z0-9]+", "", item.casefold()) for item in self.profile.prohibited_software}
        answer_key_candidates = [p for p in installed if p == "aisleriot" or p.startswith("wireshark")]
        # Also recognize exact package-name matches from a README's own
        # prohibited-software list. This is intentionally exact/near-prefix
        # matching only; display names that do not map cleanly to Debian
        # package names are reported for manual review, not guessed.
        for item in self.profile.prohibited_software:
            token = re.sub(r"[^a-z0-9]+", "", item.casefold())
            if len(token) < 4:
                continue
            for package in installed:
                package_token = re.sub(r"[^a-z0-9]+", "", package.casefold())
                if package_token == token or package_token.startswith(token):
                    answer_key_candidates.append(package)
        answer_key_candidates = sorted(set(answer_key_candidates))
        candidates = []
        for package in answer_key_candidates:
            normalized = re.sub(r"[^a-z0-9]+", "", package.casefold())
            display = "AisleRiot" if package == "aisleriot" else "Wireshark"
            display_token = re.sub(r"[^a-z0-9]+", "", display.casefold())
            if normalized in required_tokens or display_token in required_tokens:
                self.warn(f"README explicitly requires {display}; preserving installed package {package}.")
                continue
            explicitly_prohibited = normalized in prohibited_tokens or display_token in prohibited_tokens
            policy_justifies_review = (
                explicitly_prohibited
                or (display == "Wireshark" and self.profile.hacking_tools_prohibited)
                or (display == "AisleRiot" and self.profile.official_business_only)
            )
            if policy_justifies_review:
                candidates.append(package)
        if not candidates:
            print("No installed answer-key candidate package is both present and supported by the README's restrictions.")
            return
        required = {"chromium", "chromium-common", "chromium-sandbox", "openssh-server", "lightdm", "ufw"}
        if any(p in required or any(p.startswith(prefix) for prefix in PROTECTED_PACKAGE_PREFIXES) for p in candidates):
            self.warn("Candidate list unexpectedly overlaps a protected package; refusing package purge.")
            return
        print("\nAnswer-key package candidates found (each is only a proposal):")
        for package in candidates:
            print("  - " + package)
        print("A package being installed does not prove it is prohibited. Review the README rule and the exact package list before continuing.")
        if not ask("Run an APT simulated purge of these candidate packages?", default_no=True):
            return
        if not self.require_exact_confirmation("SIMULATE PURGE", "ask APT to calculate the proposed package-removal list; this simulation makes no package changes"):
            return
        if not self.ensure_apt_update():
            return
        sim = run_cmd(["apt-get", "-s", "purge", *candidates], timeout=180)
        if sim.returncode != 0:
            self.warn("APT purge simulation failed; no packages were removed.")
            print(sim.stdout or "")
            return
        removals = []
        for line in (sim.stdout or "").splitlines():
            match = re.match(r"^Remv\s+(\S+)", line)
            if match:
                removals.append(match.group(1).split(":", 1)[0])
        print("\nAPT simulated removal list:")
        for package in removals:
            print("  - " + package)
        if any(p in required or any(p.startswith(prefix) for prefix in PROTECTED_PACKAGE_PREFIXES) for p in removals):
            self.warn("APT simulation includes Chromium, OpenSSH, LightDM, UFW, or a protected package. Refusing purge.")
            return
        if not removals:
            print("APT reports no package removals; nothing to do.")
            return
        if not ask("Approve the exact simulated APT purge list above?", default_no=True):
            return
        exact = "PURGE " + " ".join(candidates)
        if not self.require_exact_confirmation(exact, "purge the listed package(s) after the simulation shown above"):
            return
        cp = run_cmd(["apt-get", "purge", *candidates], capture=False, timeout=1200)
        if cp.returncode == 0:
            self.log("Purged user-approved answer-key candidate packages: " + ", ".join(candidates))
        else:
            self.warn("APT package purge did not complete successfully.")

    def update_software(self) -> None:
        if self.args.audit_only or self.release_mismatch:
            return
        print_section("Package updates — keep configured repositories intact")
        if not ask("Refresh package lists and preview available upgrades?", default_no=True):
            return
        if not self.ensure_apt_update():
            return
        # apt-get upgrade (not full-upgrade/dist-upgrade) will not remove installed packages.
        sim = run_cmd(["apt-get", "-s", "upgrade"], timeout=300)
        if sim.returncode != 0:
            self.warn("Could not simulate package upgrades; no upgrades were applied.")
            print(sim.stdout or "")
            return
        to_install: list[tuple[str, str | None, str | None]] = []
        for line in (sim.stdout or "").splitlines():
            m = re.match(r"^Inst\s+(\S+)(?:\s+\[([^]]+)\])?\s+\(([^ )]+)", line)
            if m: to_install.append((m.group(1), m.group(2), m.group(3)))
        print(f"\nAPT reports {len(to_install)} package upgrade(s):")
        for package, old_version, new_version in to_install[:100]:
            if old_version:
                print(f"  - {package}: {old_version} -> {new_version}")
            else:
                print(f"  - {package}: upgrade to {new_version}")
        if len(to_install) > 100: print(f"  ... and {len(to_install)-100} more (full simulation is in terminal output history).")
        if not to_install:
            print("No package upgrades are currently available.")
            return
        print("\nThe script will run 'apt-get upgrade' only (not full-upgrade). APT may ask about configuration files; review each prompt.")
        if ask("Apply the upgrades listed above?", default_no=True):
            cp = run_cmd(["apt-get", "upgrade"], capture=False, timeout=3600)
            if cp.returncode == 0: self.log(f"Applied apt-get upgrade; simulated package count={len(to_install)}.")
            else: self.warn("apt-get upgrade did not complete successfully; review package manager output.")

    def ensure_chromium(self) -> None:
        if self.args.audit_only or not self.profile.chromium_required or self.release_mismatch:
            return
        if self.package_installed("chromium"):
            print("README-required Chromium is installed; it will be preserved and updated through normal APT upgrades.")
            return
        self.warn("README requires Chromium, but the chromium package is not installed.")
        self.install_packages(["chromium"], "the README-required default Chromium browser")

    def audit_display_manager(self) -> None:
        desired = self.profile.display_manager_name
        if not desired:
            return
        path = Path("/etc/systemd/system/display-manager.service")
        target = os.path.realpath(path) if path.exists() or path.is_symlink() else "not-configured"
        print(f"\nREADME-required display manager: {desired}; configured display-manager target: {target}")
        if desired.casefold() not in target.casefold():
            self.warn(f"The README requires {desired}. This tool will not switch display managers automatically because that can break the graphical login.")

    def remove_mp3_files(self) -> None:
        if self.args.audit_only:
            return
        if not self.profile.nonwork_media_prohibited:
            print("README does not explicitly prohibit non-work media; skipping MP3 scan.")
            return
        print_section("Media-file review — exact files, never wildcard deletion")
        paths: list[Path] = []
        home = Path("/home")
        if not home.is_dir():
            print("/home does not exist; skipping media scan.")
            return
        for root, dirs, files in os.walk(home, followlinks=False):
            dirs[:] = [d for d in dirs if not (Path(root) / d).is_symlink()]
            for filename in files:
                if filename.lower().endswith(".mp3"):
                    p = Path(root) / filename
                    try:
                        if p.is_file() and not p.is_symlink(): paths.append(p)
                    except OSError:
                        pass
        if not paths:
            print("No regular .mp3 files found under /home.")
            return
        print(f"Found {len(paths)} regular .mp3 file(s). The README bans non-work-related media; extension alone does not prove a file is non-work-related.")
        for p in sorted(paths):
            try: size = p.stat().st_size
            except OSError: size = -1
            print(f"\nCandidate: {p} ({size} bytes)")
            if ask("Is this file non-work-related and should it be moved out of /home into this run's private backup folder?", default_no=True):
                try:
                    # Re-check containment and symlink state immediately before unlink.
                    resolved_parent = p.parent.resolve()
                    if home.resolve() not in (resolved_parent, *resolved_parent.parents) or p.is_symlink() or not p.is_file():
                        self.warn(f"Safety check failed; not moving {p}.")
                        continue
                    # Quarantine rather than permanently deleting. Keep the
                    # original relative path under this run's private backup
                    # folder so the operator can restore a false positive.
                    destination = self.backup_dir / "removed-files" / p.relative_to(home)
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    if destination.exists() or destination.is_symlink():
                        self.warn(f"Backup destination already exists; leaving {p} in place: {destination}")
                        continue
                    shutil.move(str(p), str(destination))
                    self.log(f"Moved user-approved non-work .mp3 file to backup quarantine: {destination}")
                except OSError as exc:
                    self.warn(f"Could not move {p} to backup quarantine: {exc}")

    def audit_cron(self) -> None:
        print_section("Cron / scheduled-task review (read-only)")
        suspicious = re.compile(r"nc\.traditional|\bnetcat\b|\bncat\b|/dev/tcp/|bash\s+-i", re.I)
        found: list[tuple[str, str]] = []
        cron_files = [Path("/etc/crontab")]
        cron_d = Path("/etc/cron.d")
        if cron_d.is_dir():
            cron_files.extend(cron_d.glob("*"))
        for path in cron_files:
            if path.is_file():
                try:
                    for line in path.read_text(errors="replace").splitlines():
                        if line.strip() and not line.lstrip().startswith("#") and suspicious.search(line):
                            found.append((str(path), line.strip()))
                except OSError:
                    pass
        users_to_check = {"root"} | {u.pw_name for u in pwd.getpwall() if u.pw_uid >= 1000}
        for username in sorted(users_to_check):
            cp = run_cmd(["crontab", "-u", username, "-l"], timeout=20)
            if cp.returncode == 0:
                for line in (cp.stdout or "").splitlines():
                    if line.strip() and not line.lstrip().startswith("#") and suspicious.search(line):
                        found.append((f"crontab:{username}", line.strip()))
        if found:
            self.warn(f"Found {len(found)} cron line(s) containing netcat/shell indicators. Review manually:")
            for where, line in found:
                print(f"  [{where}] {line}")
            print("No process was killed, no cron entry was edited, and no system binary was deleted.")
        else:
            print("No netcat/reverse-shell indicators found in the inspected cron locations.")
        bin_path = Path("/usr/bin/nc.traditional")
        if bin_path.exists():
            print(f"/usr/bin/nc.traditional exists. This alone does NOT prove a backdoor; it is not deleted by this tool.")

    def audit_services(self) -> None:
        print_section("Service protection audit")
        try:
            units = run_cmd(["systemctl", "list-units", "--all", "--type=service", "--no-legend", "--no-pager"], timeout=30).stdout or ""
        except Exception:
            units = ""
        ccs_lines = [line.strip() for line in units.splitlines() if re.search(r"ccs|cyberpatriot", line, re.I)]
        if self.profile.protect_ccs:
            print("README explicitly protects the CCS Client service/process. This script contains no stop/disable/kill/remove action for CCS or CyberPatriot.")
        if ccs_lines:
            print("Potential CCS/CyberPatriot service unit(s) detected:")
            for line in ccs_lines: print("  " + line)
        ps = run_cmd(["ps", "-eo", "pid,comm,args"], timeout=20).stdout or ""
        proc_lines = [line.strip() for line in ps.splitlines() if re.search(r"ccs|cyberpatriot", line, re.I)]
        if proc_lines:
            print("Potential CCS/CyberPatriot process(es) detected:")
            for line in proc_lines[:20]: print("  " + line)
        critical_units = sorted(self.profile.critical_services)
        print("README critical services (never disabled by this tool): " + (", ".join(critical_units) or "none parsed"))

    def audit_forensics_and_rules(self) -> None:
        print_section("README-specific safeguards")
        print("- Authorized README users and their home directories are protected.")
        print("- README-critical services are excluded from disable/remove suggestions.")
        print("- CCS/CyberPatriot service/processes are never stopped, disabled, killed, or removed.")
        print("- Chromium, LightDM, OpenSSH, and UFW are protected packages/components when required by README.")
        print("- Timezone/date/time are never modified.")
        print("- Passwords from README are never printed, saved, or changed by this tool.")
        print("- APT repository files are never overwritten; the machine's detected Debian release is used as-is.")

    def run(self) -> None:
        self.start_backup()
        self.snapshot()
        self.audit_forensics_and_rules()
        self.audit_accounts()
        self.audit_services()
        self.audit_cron()
        self.audit_display_manager()
        if self.profile.firewall_name and self.profile.firewall_name.casefold() != "ufw":
            self.warn(f"The README names {self.profile.firewall_name} as the approved firewall. Automatic configuration currently supports UFW only; no substitute firewall will be enabled or installed.")
        ssh_safe = self.ssh_service_guard()
        if not self.args.audit_only:
            self.create_missing_authorized_accounts()
            self.manage_sudo_membership()
            self.remove_unapproved_accounts()
            self.change_login_min_days()
            self.configure_pwquality()
            self.remove_nullok()
            self.audit_faillock()
            self.configure_sysctl()
            self.fix_shadow_permissions()
            self.apt_daily_updates()
            self.enforce_root_login_policy()
            self.setup_ufw(ssh_safe)
            self.disable_candidate_services()
            self.ensure_chromium()
            self.update_software()
            self.remove_answer_key_packages()
            self.remove_mp3_files()
        else:
            print("\nAudit-only mode selected: no changes will be made.")
        print_section("Run complete")
        if not self.args.audit_only:
            print(f"Backup and audit folder: {self.backup_dir}")
            print(f"Action log: {self.log_path}")
        print("Review the backup folder before making any further manual changes.")
        print("Important: this program is an assistant, not a replacement for the live scoring report or a human review of the README.")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=APP_NAME)
    parser.add_argument("--readme", required=True, help="Path to this image's README (.mhtml, .mht, .html, .txt, or .md)")
    parser.add_argument("--audit-only", action="store_true", help="Read-only inventory and README parsing; make no changes")
    parser.add_argument("--inspect-readme", action="store_true", help="Parse and print the README-derived profile only; does not inspect or modify the host and does not require root")
    parser.add_argument("--backup-dir", help="Optional new backup directory (must not already exist)")
    return parser.parse_args()


def print_readme_profile(profile: ReadmeProfile) -> None:
    print_section("README values read at runtime")
    print(f"Source file: {profile.source}")
    print(f"Debian version: {profile.debian_major or 'not detected'}")
    print("Authorized administrators: " + (", ".join(sorted(profile.admins)) or "not parsed"))
    print("Authorized standard users: " + (", ".join(sorted(profile.users)) or "not parsed"))
    print("Critical services: " + (", ".join(sorted(profile.critical_services)) or "not parsed"))
    print("Required software: " + (", ".join(sorted(profile.required_software)) or "not parsed"))
    print("Prohibited software: " + (", ".join(sorted(profile.prohibited_software)) or "not parsed"))
    print(f"Policy flags: chromium={profile.chromium_required}, UFW={profile.ufw_required}, LightDM={profile.lightdm_required}, SSH={profile.ssh_required}, root-login-forbidden={profile.root_login_forbidden}, CCS-protected={profile.protect_ccs}, official-business-only={profile.official_business_only}, authorized-users-only={profile.only_authorized_users}, preserve-authorized-accounts={profile.protect_authorized_accounts}, no-time-changes={profile.no_time_changes}, forensics-first={profile.forensics_warning}, unique-id-required={profile.unique_identifier_warning}, media-prohibited={profile.nonwork_media_prohibited}, hacking-tools-prohibited={profile.hacking_tools_prohibited}")
    print("README password values are discarded after policy parsing and are never displayed or written to disk.")


def main() -> int:
    args = parse_args()
    try:
        profile = ReadmeProfile.load(Path(args.readme).expanduser())
    except Exception as exc:
        print(f"Could not safely parse README: {exc}")
        print("No changes made. Supply an MHTML, HTML, Markdown, or plain-text README.")
        return 2
    if not profile.parsed_nonempty:
        print("README appears empty after parsing. No changes made.")
        return 2
    if args.inspect_readme:
        print_readme_profile(profile)
        return 0
    if not command_exists("systemctl") or not command_exists("dpkg-query"):
        print("Required Debian tools (systemctl and dpkg-query) were not found. No changes made.")
        return 2
    if os.geteuid() != 0:
        print("Run with sudo so approved system changes can be made:")
        print("  sudo python3 cyberpatriot_debian_hardener.py --readme '/path/to/README.mhtml'")
        return 2
    lock_path = Path("/run/lock/cyberpatriot-debian-hardener.lock")
    try:
        with lock_path.open("w") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                print("Another instance of this tool is already running. Exiting.")
                return 2
            hardener = Hardener(profile, args)
            if not hardener.preflight():
                print("No system changes were made.")
                return 0
            hardener.run()
    except FileExistsError:
        print("Could not create the lock file or a new backup directory. No changes made.")
        return 2
    except KeyboardInterrupt:
        print("\nInterrupted. Any completed changes are logged and backed up; do not assume later steps ran.")
        return 130
    except Exception as exc:
        print(f"Unexpected error: {exc}")
        print("Stop here and inspect the backup/log folder before continuing.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
