# Conversation Handoff: CyberPatriot Debian 12 Hardening Project

## 1. Project overview

I participated in CyberPatriot using a Debian 12 competition image. The goal was to automate repetitive, legitimate defensive hardening tasks so the team could secure the machine efficiently and gain points without accidentally breaking required functionality.

An AI assistant helped me develop a Python-based CyberPatriot Debian hardening script and an accompanying automated tester.

**Competition result:** The script worked very well during the competition. I reported that it gained our team approximately **50 points within the first 10 minutes**. This is my personal report of the result.

The competition is now over, but the script and project may be useful for future practice rounds or further development.

## 2. Project files

The previous project was organized around these files:

- `cyberpatriot_debian_hardener.py` — the main hardening script.
- `test_cyberpatriot_debian_hardener.py` — automated tests.
- `CyberPatriot_Debian_Hardener_Guide.md` — usage documentation.
- `CyberPatriot_Debian_Hardener_Bundle.zip` — project bundle.

**Important:** These filenames come from the previous conversation. The actual file contents are not included in this handoff. I should provide Claude with the actual files or ZIP archive before Claude attempts to inspect, debug, or modify the implementation.

## 3. Automated tester

The tester can be run from the directory containing both Python files:

```bash
python3 -m unittest -v test_cyberpatriot_debian_hardener.py
```

Alternatively:

```bash
python3 test_cyberpatriot_debian_hardener.py
```

The previous assistant explained the output as follows:

- `OK` — all tests passed.
- `FAIL` — a test ran but its expected result was incorrect.
- `ERROR` — a test encountered an exception.

The previous conversation also recommended checking the main script's available arguments:

```bash
python3 cyberpatriot_debian_hardener.py --help
```

And inspecting a saved competition README:

```bash
python3 cyberpatriot_debian_hardener.py --readme /path/to/README.mhtml --inspect-readme
```

These commands were discussed in the conversation; inspect the actual script to confirm its supported arguments.

## 4. Important requirements from the competition README

The competition README was titled:

**CyberPatriot Introductory Round & Round 2 Debian 12 README**

It described a fictional company called Arc Foundry & Aerospace.

The following requirements were explicitly stated:

### System requirements

- The machine runs Debian 12.
- Use the latest official stable Debian 12 packages for required software and services.
- The default browser should be the latest stable Chromium.
- UFW is the approved firewall.
- LightDM is the required display manager.
- Users must not log in directly as root. Administrators should use `sudo`.
- All authorized users must be able to log in remotely using SSH.
- The SSH service (`sshd`) is critical and must remain enabled.
- JavaScript must not be disabled.
- The system timezone is UTC. Do not change the timezone, date, or time.

### User accounts

The README identified seven authorized administrators:

- `pparker`
- `tstark`
- `ppotts`
- `hhogan`
- `nfury`
- `mhill`
- `pcoulson`

It also identified thirteen authorized standard users:

- `bbanner`
- `swilson`
- `sstrange`
- `slang`
- `cdanvers`
- `okoye`
- `kbishop`
- `ybelova`
- `jfoster`
- `nleeds`
- `mjwatson`
- `jtorres`
- `pcarter`

That is 20 explicitly authorized accounts in total.

The README included passwords, but **they are intentionally not reproduced in this handoff**. The script should never print, log, or expose those passwords.

### Special account and password restrictions

- The primary auto-login account's password does not need to be changed. Changing it could lock the user out.
- Administrator passwords were correct during the last audit, but the README warned that they were not guaranteed to remain correct.
- Do not blindly reset administrator passwords.
- Do not remove authorized users or their home directories.

### Critical services and competition infrastructure

- Do not stop, disable, or remove the CCS Client service or process.
- Preserve authorized business-critical software and services.
- The environment should not contain non-work-related media or hacking tools.
- Centralized maintenance and polling tools are prohibited.
- Forensics Questions are available on the desktop and must be read before modifying the system.
- The Unique Identifier must be entered immediately using the desktop icon.
- The scoring report is available through a desktop icon.

The README also explained that if security settings prevent stopping the Scoring application, the safest approach is to suspend the VM. It warned against powering the VM back on before deleting it.

## 5. Original design priorities

A major requirement throughout development was that the hardener should be adaptable to different Debian 12 CyberPatriot images.

The README should be read and interpreted at runtime instead of relying on account names or rules hardcoded from an older competition image.

The original design priorities were:

1. Dynamic README parsing.
2. Read-only inspection before making changes.
3. Preview every proposed change.
4. Require individual user confirmation before applying changes.
5. Default to declining changes unless explicitly approved.
6. Preserve backups of configuration files.
7. Avoid unnecessarily destructive operations.
8. Preserve scoring infrastructure and critical competition services.
9. Avoid logging sensitive credentials.
10. Make the script understandable and easy to troubleshoot.

## 6. Important lessons and safety considerations

The previous assistant specifically warned against blindly copying potentially unsafe approaches from other Linux hardening projects.

Avoid:

- Automatically removing unfamiliar packages.
- Running broad `apt autoremove --purge` operations without reviewing the proposed removals.
- Automatically resetting passwords.
- Making generic PAM modifications without understanding their effects.
- Changing the system timezone or clock.
- Disabling SSH or breaking remote access.
- Enabling UFW without first checking SSH access and existing firewall rules.
- Removing authorized users or their home directories.
- Modifying or stopping CCS.
- Automatically deleting files or tools based only on their names.
- Assuming that a script passing its unit tests proves that every system modification is safe.

Backups, previews, and explicit approval are important.

## 7. Instructions for Claude

Please treat the actual project files as the authoritative source for the implementation. Do not assume the descriptions in this handoff accurately represent every feature of the code.

Before changing anything:

1. Inspect the actual Python script, tests, and documentation.
2. Explain the script's current architecture and what it actually changes.
3. Identify any potentially destructive operations or hidden assumptions.
4. Compare the implementation against the competition README requirements above.
5. Preserve working functionality rather than rewriting everything unnecessarily.
6. Keep the implementation adaptable to future competition images.

The competition has already concluded, and the original script reportedly performed very well. The goal of any future work should be to understand, preserve, document, and improve the project—not discard a successful implementation without a good reason.

---

**Final note:** This project was built to save time during CyberPatriot while maintaining system stability. Its success was particularly meaningful because it helped the team earn approximately 50 points in the opening 10 minutes of competition.
