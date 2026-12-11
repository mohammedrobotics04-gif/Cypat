# CyberPatriot Linux scripts: Debian 12 and Linux Mint 21 / 22

| File | What it is |
|---|---|
| `debian12.py` | Run this on **Debian 12** images |
| `mint.py` | Run this on **Linux Mint 21 / 22** images |
| `cp_core.py` | The engine both use (every fix lives here) |
| `cp_readme.py` | Finds and reads the README |
| `cp_platinum.py` | Platinum-level checks: server configs, deep backdoors, extra hardening, forensics list |
| `cp_forensics.py` | Read-only helper for answering forensics questions (decode, hash, who owns a port, ...) |
| `tests/test_cp.py` | Tests. They never change the computer |

Keep all the `.py` files in the same folder. Only Python 3 is needed, and it is already on every image.

## Competition-day steps

1. **Read the README yourself.** Enter the Unique Identifier. Take a VM snapshot if you can.
2. **Answer the forensics questions first.** The script removes backdoors, media files and users, which may be the evidence you need. `--plan` lists every question and whether it is answered. `cp_forensics.py` helps (see below).
3. Copy the folder onto the VM, for example:
   ```bash
   git clone <your repo> && cd <repo>/cp-linux
   ```
4. **Look first. This changes nothing:**
   ```bash
   sudo python3 debian12.py --plan
   ```
   (Use `mint.py` on Mint.)
5. **Run it:**
   ```bash
   sudo python3 debian12.py
   ```
6. Check the README summary it prints. **If the users, admins and critical services are wrong, answer `n`.** Everything else depends on them.
7. Answer the questions. They all come at the start. After that it runs by itself.
8. Refresh the Scoring Report. Then work through the **YOUR to-do list** at the end.

### Finding the README
On real images the README is a Desktop shortcut that opens a web page. The script finds the shortcut, reads the web address and downloads the page. If that fails, give it the README yourself:
```bash
sudo python3 mint.py --readme "https://www.uscyberpatriot.org/...readme..."
sudo python3 mint.py --readme ~/Desktop/README.html
```

## How it decides whether to ask you

| Tag | Meaning | Examples |
|---|---|---|
| **AUTO** | Safe and almost always scored. Done without asking. | Password policy, PAM `nullok`, sysctl, UFW, SSH root login, file permissions, guest account, browser pop-ups, daily updates, quick update of sudo/OpenSSH/Chromium, removing known hacking tools and games, creating README users and groups, fixing who is an admin |
| **ASK** | Usually right, but wrong if the README means something unusual. **All of them are asked at the start.** | Deleting users, setting user passwords, account lockout (faillock), disabling services not on the critical list, deleting media files, killing backdoors, editing sudoers, full system upgrade |
| **YOU** | The script can't decide these. Printed as a checklist at the end. | Unknown listening ports, files not from any package, SSH keys of normal users, startup items not from any package, README rules about specific shares/sites/uploads |

Options:
- `--auto-only` runs the AUTO fixes only and says no to every question.
- `--yes` accepts every default without asking. A random password is created and printed.

## Platinum extras (cp_platinum.py)

**Server settings** for every server that is installed. Each change is config-tested (`apache2ctl configtest`, `nginx -t`, `testparm`, `named-checkconf`, `doveconf`, `postfix check`, `visudo -c`). The server is then restarted, and if the test or the restart fails, the original files are put back automatically.

| Server | What it sets |
|---|---|
| vsftpd / proftpd / pure-ftpd | no anonymous login or upload (**unless the README asks for anonymous FTP**), users locked in their home folder, logging, root blocked; ASK: FTPS (`ssl_enable=YES`) |
| Apache | `ServerTokens Prod`, `ServerSignature Off`, `TraceEnable Off`, no directory listing, TLS 1.0/1.1 off, security headers, not running as root; ASK: disable status/autoindex/userdir/cgi/dav modules |
| PHP | `expose_php`, `display_errors`, `allow_url_include` off, safer sessions; ASK: `disable_functions` exec/system/... and `allow_url_fopen` off |
| nginx | `server_tokens off`, `autoindex off`, TLS 1.2/1.3 only |
| Samba | SMB1 off, encryption, NTLMv2 only, no guest shares (unless the README mentions guest access) |
| MySQL / MariaDB | `local-infile` off; ASK: bind to localhost; ASK: remove anonymous users, remote root and the test DB |
| PostgreSQL / BIND / Postfix / Dovecot | no `trust` logins / hide version and block zone transfers / hide banner and VRFY / no plain-text auth |

**Deep backdoor hunt:** PAM backdoors (`pam_permit` sufficient, `pam_exec`), trojaned system programs (`dpkg --verify`, then reinstall), SUID shells/editors/interpreters, dangerous capabilities (python with `cap_setuid`), root's SSH keys, systemd units, timers, autostart entries, motd/profile/apt hooks, at jobs and user crontabs not installed by any package, web shells and `phpinfo()` pages, users in root/shadow/disk/docker/**nopasswdlogin** groups, rootkit kernel modules, programs running from /tmp or deleted files.

**Extra hardening:** SHA512 password hashing, password rules for root too, world-writable system files, host key / PAM / `/root` permissions, unused kernel modules blocked, audit rules, sudo logging, `.rhosts`/`.netrc`; ASK: hide the user list on the login screen.

### Forensics helper (read-only)
```bash
python3 cp_forensics.py questions            # all questions + answered or not
python3 cp_forensics.py decode "aGVsbG8="    # base64/hex/binary/rot13/caesar/url
sudo python3 cp_forensics.py port 1337       # program, file, user, service, package behind a port
sudo python3 cp_forensics.py file /usr/share/zod/kneelB4zod.py   # owner, dates, package, hashes
sudo python3 cp_forensics.py user jonas      # groups, password age, files they own
python3 cp_forensics.py hash FILE | find NAME | grep TEXT | recent 7 | suid
```

## Things it never does
- Touch the CCS client or the scoring service. It also skips any file or folder named CyberPatriot or scoring.
- Change the time zone, date or time.
- Stop or remove a README **critical service** or README-**required** software (Chromium, LightDM, UFW, ...).
- Change **your** password or sudo rights, or the auto-login account's password.
- Use, print or save the README's passwords. They are erased before parsing.
- Delete home folders. Media files, tool archives and backdoor scripts are **moved** to `/var/backups/cyberpatriot/<time>/quarantine/`, not destroyed.
- Turn off SSH password logins. Nobody has SSH keys on these images.

Every file it edits is first copied to `/var/backups/cyberpatriot/<time>/files/`, and the run log is saved there too.

## If the score goes down
Note the last fix that ran. Copy the original file back from `/var/backups/cyberpatriot/<time>/files/...`, or move a quarantined file back. Then refresh the Scoring Report.

## Before the competition
```bash
python3 -m unittest discover -s tests -v     # parser tests, safe anywhere
python3 mint.py --plan --readme some-saved-readme.html   # read-only, works without sudo
```
Then run it for real on a **practice image** (the CP training rounds) and compare the Scoring Report with the answer key.

Tested for real (Dec 2026) in Docker on Debian 12 and a Mint 22 base, with the answer-key vulnerabilities planted: every fix ran, all critical services stayed up, and a second run changed nothing. Not testable in Docker: UFW (containers can't change the firewall) and live kernel settings. Try those on a practice VM.
