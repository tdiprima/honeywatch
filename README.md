# honeywatch 🍯 

Honeytoken intrusion detector for Linux using auditd and Go that turns raw audit logs into readable alerts.

Plant fake credential files that nobody should ever touch. Watch them with `auditd`. When something reads, writes, or executes one, `honeywatch` tells you who, what, and when:

```text
🚨 HONEYTOKEN TRIGGERED

File:     /opt/internal-api/.env
User:     user (running as root)
Process:  vim (/usr/bin/vim.basic)
Action:   truncate via editor
PID:      19530
Time:     2025-10-08 07:48:21
Success:  yes

Severity: CRITICAL
```

This is not a vulnerable service exposed to the internet. It is a tripwire: the files are bait, the contents are fake, and any access at all is suspicious.

## Requirements

- Ubuntu (or any systemd Linux with `auditd`)
- Go 1.22 or newer to build (standard library only, no third-party modules); the result is a single static binary with no runtime dependencies
- root for installing audit rules and reading the audit log

## Quick start

```bash
git clone <this repo> && cd honeywatch
CGO_ENABLED=0 go build         # 0. build ./honeywatch (as your normal user)

sudo ./plant_honeytokens.sh      # 1. create the bait files
sudo ./install_audit_rules.sh    # 2. load the auditd rules
sudo ./install_service.sh        # 3. run honeywatch as a background service

cat /opt/internal-api/.env       # 💥 trip the wire
journalctl -u honeywatch -f      # watch the alert arrive
```

## What gets planted

```text
/opt/honeytokens/
├── AWS_PRODUCTION_KEYS.txt
├── payroll_passwords.csv
├── database-backup-credentials.txt
└── DO_NOT_DELETE_PROD.key
/opt/internal-api/.env
```

Every value inside is obviously fake (`TOTALLY_FAKE_DO_NOT_USE`, `sk_live_THISISAHONEYTOKEN`, ...).

## How it works

1. **`honeywatch.rules`** tells auditd to log every read, write, execute, and attribute change (`-p rwxa`) on each bait file, tagged with the key `honeytoken`.
2. **`honeywatch`** (built from `main.go`) reads those events, either from `ausearch -k honeytoken` or by tailing `/var/log/audit/audit.log`, and groups the multi-line records into one event each.
3. For each event it pulls out the file, the user who logged in (`auid`, which survives `sudo`), the effective user (`euid`), the process, and the syscall, then prints an alert.

## Usage

```bash
sudo honeywatch                        # show all past honeytoken events
sudo honeywatch --follow               # live mode: alert as it happens
sudo honeywatch --syslog               # also send each alert to syslog (auth.crit, tag "honeywatch")
sudo honeywatch --report incident.md   # also write a Markdown incident report
honeywatch --file samples/audit.log    # parse a saved log (no root needed)
```

| Flag | With `--follow` |
|------|-----------------|
| `--syslog` | yes; this is what the systemd service runs |
| `--file PATH` | yes; follows that log instead of `/var/log/audit/audit.log` |
| `--file -` | no; stdin cannot be followed |
| `--report PATH` | no; live mode never ends, so there is no point to write it |

Without `--follow`, all flags combine. Alerts are sorted by time, so they print once the input ends.

### Severity

| Severity | When |
|----------|------|
| HIGH     | the file was opened read-only, read, or stat'd |
| CRITICAL | it was opened for writing, truncated, renamed, deleted, chmod/chown'd, executed, or touched by a copy/exfil tool (`cp`, `scp`, `curl`, `base64`, ...) |

### Process classification

The alert names the kind of tool involved: viewer (`cat`, `less`), editor (`vim`, `nano`), copy (`cp`, `rsync`), search (`grep`, `find`), script (`python3`, `bash`), or exfil (`curl`, `wget`, `nc`). Edit `toolKinds` in `main.go` and rebuild to add more.

## Files

| File | Purpose |
|------|---------|
| `plant_honeytokens.sh` | creates the bait files (`HONEY_ROOT=/tmp/x` to test without root) |
| `honeywatch.rules` | auditd watch rules; also built into the binary, so rebuild and reinstall after editing |
| `install_audit_rules.sh` | installs auditd if needed and loads the rules |
| `main.go` | the detector (`go build` produces `./honeywatch`) |
| `main_test.go` | parser, live mode, and planting tests (`go test ./...`) |
| `honeywatch.service` | systemd unit |
| `install_service.sh` | installs the built binary and enables the service |
| `samples/audit.log` | fake audit events for testing the parser |

## Testing without auditd

```bash
go build && ./honeywatch --file samples/audit.log --report /tmp/incident.md
go test ./...
```

Read from stdin with `--file -`:

```bash
cat samples/audit.log | ./honeywatch --file -
```

## Caveats

- Actions are known for x86_64 and arm64 syscalls. Other architectures, including 32-bit programs, show as `other`.
- Re-running `plant_honeytokens.sh` reads the existing bait to compare it, which trips the wire. That is expected.
- `plant_honeytokens.sh` never overwrites. If a bait path already holds something else, it stops with an error.
- A file shown as `unresolved:NAME` was opened relative to a directory auditd did not record. Treat it as a real hit.
- Built with `CGO_ENABLED=0`, user names come from `/etc/passwd` only, so LDAP/SSSD users show as `uid N`. Build without that flag (cgo on) if you need them resolved.
- `auditd` must be running or nothing is logged. Check with `sudo auditctl -l`.

<!--
sudo ./plant_honeytokens.sh
sudo ./install_audit_rules.sh
sudo ./install_service.sh
cat /opt/internal-api/.env  # 💥
journalctl -u honeywatch -f
-->

<br>
