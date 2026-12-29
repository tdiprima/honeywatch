# 🍯 honeywatch

**Fake secrets. Real alerts.**

A lightweight Linux intrusion detector powered by `auditd` and Go. Plant fake credentials, watch who touches them, and catch suspicious activity.

No exposed services. No third-party dependencies. Just a tripwire.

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

## 📋 Requirements

- Linux with systemd and `auditd`
- Go 1.22+
- Root privileges for audit rules and logs

## 🚀 Quick Start

```bash
git clone https://github.com/tdiprima/honeywatch.git
cd honeywatch
CGO_ENABLED=0 go build

sudo ./plant_honeytokens.sh
sudo ./install_audit_rules.sh
sudo ./install_service.sh

cat /opt/internal-api/.env       # 💥 FAFO
journalctl -u honeywatch -f
```

## 🎣 The Bait

```text
/opt/honeytokens/
├── AWS_PRODUCTION_KEYS.txt
├── payroll_passwords.csv
├── database-backup-credentials.txt
└── DO_NOT_DELETE_PROD.key
/opt/internal-api/.env
```

All credentials are fake. Nobody should be touching these files.

## ⚙️ How It Works

1. Plant fake credentials.
2. Watch file access with `auditd` (`rwxa`).
3. Parse audit events into human-readable alerts.

Honeywatch captures the original login user (even through `sudo`), effective user, process, file, and action.

## 💻 Usage

```bash
sudo honeywatch                       # History
sudo honeywatch --follow              # Live alerts
sudo honeywatch --syslog              # Syslog integration
sudo honeywatch --report incident.md  # Incident report
honeywatch --file samples/audit.log    # Parse saved logs
```

Live mode supports `--syslog` and file paths, but not reports or stdin.

## 🚨 Threat Levels

| Severity | Activity |
|---|---|
| 🟠 HIGH | Reading or inspecting files |
| 🔴 CRITICAL | Writing, deleting, renaming, executing, changing permissions, copying or exfiltrating |

Honeywatch also classifies tools: viewers, editors, scripts, search, copy, and exfiltration tools.

## 🧪 Testing

No auditd? No problem.

```bash
go build
./honeywatch --file samples/audit.log
go test ./...
```

## ⚠️ Heads Up

- Replanting honeytokens triggers alerts. Expected behavior.
- Existing files are never overwritten.
- Unresolved filenames still count as hits.
- Syscall classification supports x86_64 and arm64.
- LDAP/SSSD username resolution requires a cgo-enabled build.
- No running `auditd` = no detection.

```bash
sudo auditctl -l
```

**Stay suspicious. Trust nothing. 🍯**

<br>
