# CyberPatriot Debian Hardener — User Guide

## Important: README-driven, not image-specific

The hardener does **not** contain the usernames, passwords, required software, or critical services from the README uploaded in the chat. At runtime, you must give it the README belonging to the Debian VM you are currently working on. It parses that file and builds its user allowlist, required-component list, prohibited-software list, and protected-service list from the target README.

The uploaded README was used only as one parser test case. A separate test README with different users, services, software, and policy values is also included in the parser tests. The uploaded README and answer-key PDF describe different training-image contexts; account names from the PDF are not hardcoded.

## Files

- `cyberpatriot_debian_hardener.py` — interactive hardening tool.
- `test_cyberpatriot_debian_hardener.py` — safe parser regression tests; does not change the host.

No target README is bundled because competition READMEs can contain credentials. Keep the actual README on the target VM and pass its path using `--readme`.

## 1. Start with a VM snapshot and forensics

Before using any hardening tool, create a snapshot/checkpoint of the VM in your hypervisor. Read and record the answers to every forensics question and complete any CyberPatriot Unique Identifier steps first. The program also asks you to confirm these README requirements when it detects them.

This script is intended for disposable CyberPatriot Debian virtual machines, not production computers or shared systems.

## 2. Find the target VM's README

Copy the script to the Debian VM. Find the README file on that VM (for example, on the desktop):

```bash
find "$HOME/Desktop" -maxdepth 2 -type f \\
  \( -iname '*readme*.mht' -o -iname '*readme*.mhtml' \\
     -o -iname '*readme*.html' -o -iname '*readme*.htm' \\
     -o -iname '*readme*.txt' -o -iname '*readme*.md' \) -print
```

The parser supports MHTML/MHT, HTML/HTM/XHTML, Markdown, and plain-text README files. It does not parse PDF files.

## 3. Inspect the values parsed from that README — no root, no changes

Run this first, substituting the actual path:

```bash
python3 cyberpatriot_debian_hardener.py \\
  --readme "$HOME/Desktop/README.mhtml" \\
  --inspect-readme
```

Check the output carefully. It should show the Debian major version, the authorized administrators and standard users, critical services, required software, prohibited software, and detected policy flags. Password values are redacted before the policy parser runs; they are not printed, logged, stored in the backup, or used to set account passwords.

**Do not proceed unless the parsed users, services, and software match the README on that exact VM.** If a section says `NOT DETECTED`, `not parsed`, or appears incomplete, stop and review the README format instead of guessing.

## 4. Run a read-only system audit

This inspects the Debian host but does not apply hardening changes or create the backup folder:

```bash
sudo python3 cyberpatriot_debian_hardener.py \\
  --readme "$HOME/Desktop/README.mhtml" \\
  --audit-only
```

Review the account, sudo membership, service, listening-port, cron, display-manager, and firewall information.

## 5. Run the interactive hardener

Only after reviewing the parsed README and audit:

```bash
sudo python3 cyberpatriot_debian_hardener.py \\
  --readme "$HOME/Desktop/README.mhtml"
```

Every mutating action is separately previewed and asks for approval. The default answer is **No**. Some higher-impact actions require typing an exact phrase after the yes/no prompt. Press Enter or answer `n` to skip anything you do not understand.

The program checks the host OS and refuses to apply changes if the README's Debian major version conflicts with the target host. It also refuses account changes when it cannot parse a reliable authorized-user section, and refuses service disabling when it cannot parse the critical-services section.

## What it can help with

- Derives users, admin roles, required software, browser, firewall, display manager, critical services, and policy flags from the README supplied at runtime.
- Reviews missing/extra human accounts and sudo membership. Any proposed account creation, group change, or non-README account removal is individually confirmed. Account removal uses `deluser` without `--remove-home`; home directories are preserved, and account databases are backed up first.
- Sets the default minimum password age to 7 days when approved.
- Adds/raises `minlen=12` on an existing active `pam_pwquality` rule. It does not invent PAM stack ordering.
- Removes the `nullok` option from active `pam_unix.so` authentication lines when approved.
- Audits faillock configuration, but does not automatically rewire the PAM stack.
- Offers TCP SYN-cookie hardening. IPv4 forwarding requires an additional exact confirmation and is skipped when common container/VPN/bridge indicators are detected.
- Reviews `/etc/shadow` permissions and offers mode `0640` without changing owner or group.
- Enables daily APT package-list refreshes when approved.
- Checks the README-required SSH service. If missing, it offers to install `openssh-server`; starting/enabling it is separately confirmed. It validates SSH configuration before root-login hardening.
- Offers the README-required UFW firewall only when UFW is the approved firewall. It reviews listening ports, protects an SSH port before enabling UFW, preserves existing rules, does not reset UFW, does not change the outgoing policy, and stops if it detects a competing active firewall or an explicit deny rule conflicting with SSH.
- Reviews Apache2 and vsftpd as answer-key candidate services only. Each disable/stop action requires separate confirmation and an exact service-name confirmation. It never disables a README-critical service.
- Simulates upgrades and purges before applying them. Uses `apt-get upgrade`, not `full-upgrade` or `dist-upgrade`, and never overwrites APT repository files. APT still shows its own dependency/configuration prompts.
- Preserves required Chromium, OpenSSH, LightDM, and UFW packages.
- When the README explicitly bans non-work media, it finds `.mp3` files under `/home` and offers to move each selected file into a private quarantine folder rather than permanently deleting it.
- Reviews cron entries for netcat/reverse-shell indicators but does not kill a process, edit cron, or delete binaries based on a filename alone.

## Deliberate safety limits

This is an assistant, not an all-purpose automatic image fixer. It intentionally does **not**:

- Change existing account passwords or reuse passwords printed in the README.
- Change the date, time, or timezone.
- Stop, disable, kill, or remove the CCS Client or CyberPatriot scoring processes.
- Remove authorized users or their home directories.
- Disable OpenSSH when the README requires remote SSH.
- Remove Chromium, LightDM, UFW, or OpenSSH when they are required by the README.
- Reset UFW, replace APT sources, run `apt-get full-upgrade`, use wildcard file deletion, or run `userdel -r`.
- Automatically apply the answer key's `pam_faillock` profile recipe. PAM stack ordering differs between images; an incorrect configuration can lock out every user, including SSH administrators.
- Automatically kill or delete a suspected netcat backdoor. Cron matches and binaries require human investigation.
- Automatically switch display managers, add arbitrary ports, or remove unknown packages/services.

A parser cannot understand every possible README layout. The explicit inspection step exists so you can catch unsupported formatting before any host changes.

## Backups and recovery

On a normal interactive run, the program creates a new folder such as:

```text
/var/backups/cyberpatriot-hardening-YYYYMMDD-HHMMSS/
```

It contains a baseline snapshot, an action log, original copies of configuration files changed by the script, and a `removed-files` quarantine for user-approved media moves. Before account or group changes, it also copies `/etc/passwd`, `/etc/shadow`, `/etc/group`, and `/etc/gshadow` into the private backup tree. The backup directory is created with mode `0700`; treat it as sensitive because the account database backup includes password hashes.

These backups are **not** a VM snapshot and are not a universal one-click rollback. If a step behaves unexpectedly, stop, preserve the log, and restore the VM snapshot where possible. Do not blindly copy all backup files over a live system after other changes have happened.

An alternate backup path can be supplied, but it must not already exist:

```bash
sudo python3 cyberpatriot_debian_hardener.py \\
  --readme "$HOME/Desktop/README.mhtml" \\
  --backup-dir "/var/backups/my-cp-run"
```

## Run the parser regression tests

These tests use small synthetic HTML/MHTML fixtures with different account names, software, services, and settings. They do not require root and do not touch system files:

```bash
python3 test_cyberpatriot_debian_hardener.py
```

The delivered version was syntax-checked and passed four parser regression tests, plus an additional check against the uploaded MHTML README. It has not been executed against your live VM image, so take a snapshot and use inspect/audit mode first.
