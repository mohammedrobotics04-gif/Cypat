"""README finder and parser for CyberPatriot Linux images.

Finds the README (Desktop shortcut -> URL, saved .html/.mhtml, or plain text),
turns it into plain text, throws away every password value, and pulls out
everything the hardening engine needs:

  * authorized administrators and users (and which one is "you")
  * critical services, required software, prohibited software
  * groups to create / users to add to groups
  * new accounts to create and "must change password at next login" users
  * policy flags (SSH required, root login forbidden, firewall name, ...)
  * every other instruction sentence, so the team can read them as a checklist

Only the Python standard library is used.
"""

from __future__ import annotations

import email
import email.policy
import re
import ssl
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path

USERNAME_RE = r"[a-z_][a-z0-9_-]*(?:\.[a-z0-9_-]+)*"

# Words that look like usernames but are not.
NOT_USERNAMES = {
    "password", "passwords", "you", "none", "and", "the", "users", "user",
    "administrators", "administrator", "admin", "admins", "authorized",
    "na", "n/a", "tbd", "root",
}


class _HTMLText(HTMLParser):
    """Visible text from HTML, with a line break at every block element."""

    BLOCKS = {
        "address", "article", "blockquote", "br", "dd", "div", "dl", "dt",
        "fieldset", "figcaption", "figure", "footer", "h1", "h2", "h3", "h4",
        "h5", "h6", "header", "hr", "li", "main", "ol", "p", "pre", "section",
        "table", "tr", "td", "th", "caption", "ul", "title",
    }
    SKIP = {"script", "style", "svg", "noscript", "head"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.skip_depth = 0
        self.in_pre = 0

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.skip_depth += 1
            return
        if tag == "pre":
            self.in_pre += 1
        if not self.skip_depth and tag in self.BLOCKS:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in self.SKIP:
            self.skip_depth = max(0, self.skip_depth - 1)
            return
        if tag == "pre":
            self.in_pre = max(0, self.in_pre - 1)
        if not self.skip_depth and tag in self.BLOCKS:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self.skip_depth:
            self.parts.append(data)

    def text(self) -> str:
        raw = "".join(self.parts).replace("\xa0", " ")
        out: list[str] = []
        for line in raw.splitlines():
            line = re.sub(r"[\t\r ]+", " ", line).strip()
            if line:
                out.append(line)
            elif out and out[-1] != "":
                out.append("")
        return "\n".join(out)


def _normalize_quotes(text: str) -> str:
    table = {
        "‘": "'", "’": "'", "“": '"', "”": '"',
        "–": "-", "—": "-", "�": "'",
    }
    for a, b in table.items():
        text = text.replace(a, b)
    return re.sub(r"'{2,}", "'", text)


def html_to_text(html: str) -> str:
    p = _HTMLText()
    p.feed(html)
    return p.text()


def bytes_to_text(raw: bytes, name_hint: str = "") -> str:
    """Turn README bytes (MHTML, HTML or text) into plain text."""
    hint = name_hint.lower()
    head = raw[:2000].lower()
    if hint.endswith((".mhtml", ".mht")) or b"mime-version:" in head[:400]:
        msg = email.message_from_bytes(raw, policy=email.policy.default)
        parts = list(msg.walk()) if msg.is_multipart() else [msg]
        part = next((p for p in parts if p.get_content_type() == "text/html"), None)
        if part is None:
            part = next((p for p in parts if p.get_content_type() == "text/plain"), None)
        if part is None:
            raise ValueError("The MHTML file has no HTML or text part.")
        payload = part.get_content()
        if isinstance(payload, bytes):
            payload = payload.decode(part.get_content_charset() or "utf-8", "replace")
        decoded = str(payload)
    else:
        if b"\x00" in raw[:4096]:
            raise ValueError("This looks like a binary file, not a README.")
        decoded = raw.decode("utf-8", "replace")
    low = decoded[:3000].lower()
    if "<html" in low or "<!doctype" in low or "<body" in low or "<div" in low:
        decoded = html_to_text(decoded)
    return _normalize_quotes(decoded.replace("\r\n", "\n").replace("\r", "\n"))


def fetch_url(url: str, timeout: int = 20) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64)"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except ssl.SSLError:
        # Practice images sometimes have a wrong clock or old CA bundle.
        ctx = ssl._create_unverified_context()
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.read()


def url_from_desktop_file(path: Path) -> str | None:
    try:
        data = path.read_text(errors="replace")
    except OSError:
        return None
    m = re.search(r"""(?:https?|file)://[^\s"'<>]+""", data)
    return m.group(0) if m else None


def find_readme_candidates(homes: list[Path]) -> list[Path]:
    """README-looking files on the Desktop of the given home folders."""
    found: list[Path] = []
    for home in homes:
        for desk in (home / "Desktop", home / "desktop", home):
            if not desk.is_dir():
                continue
            try:
                entries = sorted(desk.iterdir())
            except OSError:
                continue
            for p in entries:
                if p.is_file() and "readme" in p.name.lower():
                    found.append(p)
    # .desktop shortcuts first: on real images the README is a link to a web page.
    found.sort(key=lambda p: (not p.name.lower().endswith(".desktop"), str(p)))
    seen, unique = set(), []
    for p in found:
        if p not in seen:
            seen.add(p)
            unique.append(p)
    return unique


def load_readme_text(source: str) -> tuple[str, str]:
    """Return (plain text, description of where it came from)."""
    if re.match(r"(?i)^https?://", source):
        return bytes_to_text(fetch_url(source), source), source
    if source.lower().startswith("file://"):
        source = urllib.request.url2pathname(source[7:])
    path = Path(source).expanduser()
    if not path.is_file():
        raise ValueError(f"README not found: {path}")
    if path.name.lower().endswith(".desktop"):
        url = url_from_desktop_file(path)
        if not url:
            raise ValueError(f"No web address found inside {path}")
        text, _ = load_readme_text(url)
        return text, f"{path} -> {url}"
    return bytes_to_text(path.read_bytes(), path.name), str(path)


def redact_passwords(text: str) -> str:
    """Remove every password value. Nothing downstream ever sees them."""
    out: list[str] = []
    redact_next = False
    for line in text.splitlines():
        if re.match(r"(?i)^\s*(?:password|pass|pw)\s*[:=]\s*\S", line):
            out.append("password: [REDACTED]")
            redact_next = False
        elif re.match(r"(?i)^\s*(?:password|pass|pw)\s*[:=]?\s*$", line):
            out.append("password: [REDACTED]")
            redact_next = True
        elif redact_next and line.strip():
            out.append("[REDACTED]")
            redact_next = False
        else:
            # "alice  password: hunter2" on one line
            line = re.sub(r"(?i)(password\s*[:=]\s*)\S.*$", r"\1[REDACTED]", line)
            out.append(line)
    return "\n".join(out)


HEADINGS = (
    r"Authorized Administrators?(?: and Users)?",
    r"Authorized Users",
    r"Competition Guidelines",
    r"Critical Services",
    r"(?:Required|Authorized|Approved) (?:Software|Applications|Programs)",
    r"Prohibited (?:Software|Applications|Programs|Files)",
    r"Competition Scenario",
    r"Forensics Questions",
    r"Unique Identifier",
)
_HEADING_LINE = re.compile(r"(?im)^[ \t]*(?:" + "|".join(HEADINGS) + r")[ \t]*:?[ \t]*$")


@dataclass
class Readme:
    source: str = ""
    os_name: str | None = None            # "debian 12", "linux mint 21", ...
    admins: list[str] = field(default_factory=list)
    users: list[str] = field(default_factory=list)
    you: str | None = None
    critical_services: list[str] = field(default_factory=list)   # raw words from README
    critical_section_found: bool = False
    required_software: list[str] = field(default_factory=list)
    prohibited_software: list[str] = field(default_factory=list)
    groups: dict[str, list[str]] = field(default_factory=dict)   # group -> members to add
    groups_to_create: list[str] = field(default_factory=list)
    new_accounts: dict[str, str] = field(default_factory=dict)   # name -> "admin"/"user"
    change_at_next_login: list[str] = field(default_factory=list)
    browser: str | None = None
    firewall: str | None = None
    display_manager: str | None = None
    ssh_required: bool = False
    root_login_forbidden: bool = False
    media_prohibited: bool = False
    hacking_tools_prohibited: bool = False
    business_only: bool = False
    no_time_change: bool = False
    instructions: list[str] = field(default_factory=list)
    text: str = ""                         # password-free text, kept for keyword checks

    @property
    def authorized(self) -> list[str]:
        return sorted(set(self.admins) | set(self.users))

    def mentions(self, word: str) -> bool:
        return bool(re.search(r"(?i)(?<![a-z0-9])" + re.escape(word) + r"(?![a-z0-9])", self.text))

    def mention_context(self, word: str, width: int = 90) -> list[str]:
        out = []
        for m in re.finditer(r"(?i)(?<![a-z0-9])" + re.escape(word) + r"(?![a-z0-9])", self.text):
            out.append(self.text[max(0, m.start() - width): m.end() + width].replace("\n", " "))
        return out


def _section(text: str, heading: str) -> str | None:
    m = re.search(r"(?im)^[ \t]*(?:" + heading + r")[ \t]*:?[ \t]*$", text)
    if not m:
        return None
    nxt = _HEADING_LINE.search(text, m.end())
    return text[m.end(): nxt.start() if nxt else len(text)]


def _names_from_block(block: str) -> tuple[list[str], str | None]:
    names: list[str] = []
    you = None
    started = False
    for raw in block.splitlines():
        line = raw.strip().lstrip("*-• ").strip()
        line = re.sub(r"^\d+[.)]\s*", "", line)
        if not line or line == "[REDACTED]" or re.match(r"(?i)^password", line):
            continue
        m = re.fullmatch(r"(" + USERNAME_RE + r")\s*(\([^)]*\))?\s*(?:[:,-].*)?", line)
        if m and m.group(1) not in NOT_USERNAMES:
            names.append(m.group(1))
            started = True
            if m.group(2) and "you" in m.group(2).lower():
                you = m.group(1)
            continue
        # A long prose line after the names means the list is over.
        if started and len(line.split()) >= 4:
            break
    return list(dict.fromkeys(names)), you


def _sentences(text: str) -> list[str]:
    flat = re.sub(r"[ \t]+", " ", text)
    pieces = re.split(r"(?<=[.!?])\s+|\n{2,}|\n(?=[A-Z])", flat)
    return [re.sub(r"\s+", " ", p).strip() for p in pieces if p.strip()]


BOILERPLATE = re.compile(
    r"(?i)unique identifier|forensics question|scoring report|javascript|stop scoring|"
    r"copyright|air & space forces|ccs client|suspend the virtual machine|power on the vm|"
    r"read the entire readme|password protected|securely saved|time zone|"
    r"authorized administrator passwords were correct|not required to change the password|"
    r"changing the password of a user|better competition experience"
)
INSTRUCTION = re.compile(
    r"(?i)\b(must|should|required?|requires|need|needs|management|policy|do not|don't|"
    r"only|prohibited|critical|create|add|allow|disable|enable|configure|install|remove|"
    r"never|ensure|make sure)\b"
)


def parse_readme(text: str, source: str = "") -> Readme:
    text = redact_passwords(_normalize_quotes(text))
    # Cut away the web-site navigation around a saved README page.
    start = re.search(r"(?im)^.*\bREADME\b.*$\n(?=[\s\S]*Authorized)", text)
    end = re.search(r"(?i)The CyberPatriot Competition System is the property|Copyright \(?c\)?|Copyright ©", text)
    body = text[start.start() if start else 0: end.start() if end else len(text)]
    r = Readme(source=source, text=body)

    m = re.search(r"(?i)\b(debian|ubuntu|linux mint|mint|fedora|centos|rhel)\s+(\d+(?:\.\d+)?)", body)
    if m:
        r.os_name = f"{m.group(1).lower()} {m.group(2)}"

    # ---- users -----------------------------------------------------------
    admin_block = _section(body, r"Authorized Administrators?")
    user_block = _section(body, r"Authorized Users")
    if admin_block is not None:
        r.admins, r.you = _names_from_block(admin_block)
    if user_block is not None:
        r.users, you2 = _names_from_block(user_block)
        r.you = r.you or you2
    r.users = [u for u in r.users if u not in r.admins]

    # ---- critical services -------------------------------------------------
    crit = _section(body, r"Critical Services")
    if crit is not None:
        crit = re.split(r"(?i)before you make any changes|authorized administrators", crit)[0]
        for line in crit.splitlines():
            line = line.strip().lstrip("-*• ").strip().rstrip(".")
            for item in re.split(r"[,;]", line):
                item = item.strip()
                if item and len(item.split()) <= 5 and item.lower() not in {"none", "n/a", "na", "(none)"}:
                    r.critical_services.append(item)
        r.critical_section_found = True
    for m in re.finditer(r"(?i)\b([A-Za-z0-9_.@-]+(?: [A-Za-z0-9_.@-]+)?) (?:is|are) (?:a )?critical services?\b", body):
        r.critical_services.append(m.group(1))
        r.critical_section_found = True
    r.critical_services = list(dict.fromkeys(r.critical_services))

    # ---- named components --------------------------------------------------
    m = re.search(r"(?is)default (?:web )?browser.{0,200}?\b(?:should be|must be|is)\b\s+(?:the\s+)?"
                  r"(?:latest\s+(?:official\s+)?(?:stable\s+)?version\s+of\s+)?([A-Za-z][\w+-]*)", body)
    if m:
        r.browser = m.group(1)
    m = re.search(r"(?is)approved firewall.{0,150}?\b(?:is|must be|should be)\b\s+(?:the\s+)?([A-Za-z][\w+-]*)", body)
    if m:
        r.firewall = m.group(1)
    m = re.search(r"(?is)display manager.{0,150}?\b(?:remain set to|remain|be set to|must be|should be|is)\b\s+(?:the\s+)?([A-Za-z][\w+-]*)", body)
    if m:
        r.display_manager = m.group(1)

    for heading, target in ((r"(?:Required|Authorized|Approved) (?:Software|Applications|Programs)", r.required_software),
                            (r"Prohibited (?:Software|Applications|Programs)", r.prohibited_software)):
        block = _section(body, heading)
        if block:
            for line in block.splitlines():
                line = re.sub(r"^\d+[.)]\s*", "", line.strip().lstrip("-*• ")).rstrip(".;, ")
                if line and len(line.split()) <= 5:
                    target.append(line)
    for name in (r.browser, r.firewall, r.display_manager):
        if name:
            r.required_software.append(name)
    # "Users need Firefox and LibreOffice" style sentences
    for s in _sentences(body):
        if re.search(r"(?i)\b(need|needs|require|requires|use|uses|must have)\b.*\b(software|program|application|installed|access to)\b", s):
            for word in re.findall(r"\b([A-Z][A-Za-z0-9+.-]{2,})\b", s):
                if word.lower() not in {"the", "all", "users", "management", "company", "employees", "this", "they"}:
                    r.required_software.append(word)
    r.required_software = list(dict.fromkeys(r.required_software))

    # ---- policy flags ------------------------------------------------------
    low = body.lower()
    r.ssh_required = bool(re.search(r"log ?in remotely using ssh|remote(?:ly)? (?:access|log ?in).{0,40}ssh|sshd? is a critical service", low)) \
        or any(re.search(r"(?i)ssh", s) for s in r.critical_services)
    r.root_login_forbidden = bool(re.search(r"never let users log in as root|root login|log in (?:directly )?as root|login as root", low))
    r.media_prohibited = bool(re.search(r"non[- ]?work[- ]related media|media files.{0,60}prohibited|music|video files", low))
    r.hacking_tools_prohibited = "hacking tool" in low
    r.business_only = bool(re.search(r"official business use only|business use only|official use only", low))
    r.no_time_change = "do not change the time zone" in low

    # ---- groups / new accounts / next-login ----------------------------------
    known = set(r.authorized)
    sentences = _sentences(body)
    lines = body.splitlines()
    for i, s in enumerate(sentences):
        sl = s.lower()
        if "group" in sl:
            window = s
            if s.rstrip().endswith(":") and i + 1 < len(sentences):
                window = s + " " + " ".join(sentences[i + 1:i + 3])
            for gm in re.finditer(r"""(?i)\bgroups?\s+(?:called|named)?\s*["']?(""" + USERNAME_RE + r""")["']?""", window):
                g = gm.group(1).lower()
                if g in {"called", "named", "and", "the", "with", "to", "of", "for", "is", "are", "membership", "members"}:
                    continue
                members = [n for n in re.findall(r"\b(" + USERNAME_RE + r")\b", window) if n in known and n != g]
                if re.search(r"(?i)\b(create|make|new|add a)\b[^.]{0,30}\bgroup", window):
                    if g not in r.groups_to_create:
                        r.groups_to_create.append(g)
                if members or g in r.groups_to_create:
                    r.groups.setdefault(g, [])
                    for n in members:
                        if n not in r.groups[g]:
                            r.groups[g].append(n)
        m = re.search(r"(?i)\bcreate\b[^.]{0,40}?\b(administrator|admin|standard|user)?\s*(?:user\s+)?account\s+(?:for|named|called)\s+(?:the\s+)?(?:user\s+)?[\"']?(" + USERNAME_RE + r")", s)
        if m and m.group(2) not in NOT_USERNAMES:
            kind = "admin" if (m.group(1) or "").lower().startswith("admin") else "user"
            r.new_accounts[m.group(2)] = kind
        if re.search(r"(?i)next (?:log ?in|logon|sign ?in)|change (?:their|his|her|the) password (?:when|at|on)", s):
            for n in re.findall(r"\b(" + USERNAME_RE + r")\b", s):
                if n in known or n in r.new_accounts:
                    r.change_at_next_login.append(n)
            if not any(n in s for n in list(known) + list(r.new_accounts)) and r.new_accounts:
                r.change_at_next_login.extend(r.new_accounts)
    for name, kind in r.new_accounts.items():
        if kind == "admin" and name not in r.admins:
            r.admins.append(name)
        elif kind == "user" and name not in r.admins and name not in r.users:
            r.users.append(name)
    r.change_at_next_login = list(dict.fromkeys(r.change_at_next_login))
    del lines

    # ---- instruction sentences for the human checklist ----------------------
    for s in sentences:
        if len(s) < 25 or len(s) > 400 or BOILERPLATE.search(s) or "[REDACTED]" in s:
            continue
        if INSTRUCTION.search(s):
            r.instructions.append(s)
    r.instructions = list(dict.fromkeys(r.instructions))
    return r


def summary_lines(r: Readme) -> list[str]:
    def j(items):
        return ", ".join(items) if items else "(none found)"
    out = [
        f"README source       : {r.source}",
        f"Operating system    : {r.os_name or '(not stated)'}",
        f"You (operator)      : {r.you or '(not marked)'}",
        f"Administrators ({len(r.admins):2d}) : {j(r.admins)}",
        f"Standard users ({len(r.users):2d}) : {j(r.users)}",
        f"Critical services   : {j(r.critical_services)}" + ("" if r.critical_section_found else "   <-- no Critical Services section found"),
        f"Required software   : {j(r.required_software)}",
    ]
    if r.prohibited_software:
        out.append(f"Prohibited software : {j(r.prohibited_software)}")
    if r.groups:
        out.append("Group instructions  : " + "; ".join(
            f"{g}{' (create)' if g in r.groups_to_create else ''} <- {', '.join(m) or 'no members'}" for g, m in r.groups.items()))
    if r.new_accounts:
        out.append("New accounts        : " + ", ".join(f"{n} ({k})" for n, k in r.new_accounts.items()))
    if r.change_at_next_login:
        out.append("Change pw next login: " + ", ".join(r.change_at_next_login))
    flags = [name for name, on in (
        ("SSH required", r.ssh_required), ("no root login", r.root_login_forbidden),
        ("media banned", r.media_prohibited), ("hacking tools banned", r.hacking_tools_prohibited),
        ("business use only", r.business_only), ("don't touch time", r.no_time_change)) if on]
    out.append(f"Firewall / DM       : {r.firewall or '-'} / {r.display_manager or '-'}")
    out.append(f"Policy flags        : {', '.join(flags) or '(none)'}")
    return out
