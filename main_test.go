package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Fixed uid -> name table so tests don't depend on the machine's accounts.
func stubUsers(t *testing.T) {
	names := map[string]string{"0": "root", "33": "www-data", "1000": "alice", "1001": "bob"}
	orig := lookupUser
	lookupUser = func(uid string) (string, error) {
		if n, ok := names[uid]; ok {
			return n, nil
		}
		return "", errors.New("no such user")
	}
	t.Cleanup(func() { lookupUser = orig })
}

func sampleAlerts(t *testing.T) []*alert {
	t.Helper()
	stubUsers(t)
	var alerts []*alert
	as := newAssembler(func(a *alert) { alerts = append(alerts, a) })
	readFromFile("samples/audit.log", as.add)
	as.flushIdle(0)
	return alerts
}

func alertsFrom(lines ...string) []*alert {
	var alerts []*alert
	as := newAssembler(func(a *alert) { alerts = append(alerts, a) })
	for _, line := range lines {
		as.add(line)
	}
	as.flushIdle(0)
	return alerts
}

func TestParseFields(t *testing.T) {
	got := parseFields(`pid=123 comm="cat" exe="/usr/bin/cat" key="honeytoken"`)
	want := map[string]string{"pid": "123", "comm": "cat", "exe": "/usr/bin/cat", "key": "honeytoken"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}

func TestSampleLog(t *testing.T) {
	alerts := sampleAlerts(t)

	// The /etc/hostname event and the junk line must not produce alerts.
	if len(alerts) != 4 {
		t.Fatalf("got %d alerts, want 4", len(alerts))
	}

	byFile := map[string]*alert{}
	for _, a := range alerts {
		byFile[a.file] = a
	}

	cases := []struct {
		file, user, effUser, action, kind, severity string
	}{
		{"/opt/honeytokens/AWS_PRODUCTION_KEYS.txt", "alice", "alice", "open", "viewer", "HIGH"},
		{"/opt/internal-api/.env", "alice", "root", "truncate", "editor", "CRITICAL"},
		{"/opt/honeytokens/payroll_passwords.csv", "unknown", "www-data", "open", "exfil", "CRITICAL"},
		{"/opt/honeytokens/DO_NOT_DELETE_PROD.key", "bob", "bob", "delete", "unknown", "CRITICAL"},
	}
	for _, c := range cases {
		a := byFile[c.file]
		if a == nil {
			t.Errorf("no alert for %s", c.file)
			continue
		}
		got := []string{a.user, a.effectiveUser, a.action, a.kind, a.severity}
		want := []string{c.user, c.effUser, c.action, c.kind, c.severity}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s: got %v, want %v", c.file, got, want)
		}
	}
}

func TestUsernameFallbacks(t *testing.T) {
	stubUsers(t)
	if got := username("", false); got != "unknown" {
		t.Errorf("missing uid: got %q", got)
	}
	if got := username("4294967295", true); got != "unknown" {
		t.Errorf("unset auid: got %q", got)
	}
	if got := username("4242", true); got != "uid 4242" {
		t.Errorf("unknown uid: got %q", got)
	}
}

func TestWriteReport(t *testing.T) {
	alerts := sampleAlerts(t)
	path := filepath.Join(t.TempDir(), "incident.md")
	if err := writeReport(alerts, path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"- Alerts: 4", "- Highest severity: CRITICAL", "| bob | rm | delete |"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("report missing %q", want)
		}
	}
}

func TestBaitPaths(t *testing.T) {
	stubUsers(t)
	const cwdOpen = "syscall=257 a0=ffffff9c"
	const inBait = `cwd="/opt/honeytokens"`
	cases := []struct {
		name, syscall, cwd string
		paths              []string
		want               string // "" means no alert
	}{
		{"relative to cwd", cwdOpen, inBait, []string{`name="AWS.txt" nametype=NORMAL`}, "/opt/honeytokens/AWS.txt"},
		{"dot-dot", cwdOpen, `cwd="/opt/internal-api"`, []string{`name="../honeytokens/AWS.txt"`}, "/opt/honeytokens/AWS.txt"},
		{"legacy open", "syscall=2 a0=7ffe", inBait, []string{`name="AWS.txt"`}, "/opt/honeytokens/AWS.txt"},
		{"relative elsewhere", cwdOpen, `cwd="/etc"`, []string{`name="hostname"`}, ""},
		{"unknown dirfd", "syscall=257 a0=5", `cwd="/root"`, []string{`name="AWS.txt"`}, "unresolved:AWS.txt"},
		{"second dirfd unknown", "syscall=316 a0=ffffff9c a2=5", `cwd="/root"`, []string{`name="AWS.txt"`}, "unresolved:AWS.txt"},
		{"arm64 openat", "arch=c00000b7 syscall=56 a0=ffffff9c", inBait, []string{`name="AWS.txt"`}, "/opt/honeytokens/AWS.txt"},
		{"arm64 unknown dirfd", "arch=c00000b7 syscall=35 a0=5", inBait, []string{`name="AWS.txt"`}, "unresolved:AWS.txt"},
		{"unsupported arch", "arch=40000003 syscall=5 a0=ffffff9c", inBait, []string{`name="AWS.txt"`}, "unresolved:AWS.txt"},
		{"no cwd record", cwdOpen, "", []string{`name="AWS.txt"`}, "unresolved:AWS.txt"},
		{"descriptor only", "syscall=91 a0=3", inBait, []string{`name=(null)`}, "unresolved:(null)"},
		{"hex cwd", cwdOpen, "cwd=2F6F70742F6D7920646972", []string{`name="../honeytokens/AWS.txt"`}, "/opt/honeytokens/AWS.txt"},
		{"target beats later parent", "syscall=87 a0=55", inBait,
			[]string{`name="AWS.txt" nametype=DELETE`, `name="/opt/honeytokens" nametype=PARENT`}, "/opt/honeytokens/AWS.txt"},
		{"unresolved target beats parent", "syscall=263 a0=5", inBait,
			[]string{`name="AWS.txt" nametype=DELETE`, `name="/opt/honeytokens" nametype=PARENT`}, "unresolved:AWS.txt"},
	}
	for _, c := range cases {
		const id = " msg=audit(1759924101.112:1): "
		lines := []string{"type=SYSCALL" + id + "arch=c000003e " + c.syscall + ` key="honeytoken"`}
		if c.cwd != "" {
			lines = append(lines, "type=CWD"+id+c.cwd)
		}
		for _, p := range c.paths {
			lines = append(lines, "type=PATH"+id+p)
		}
		got := ""
		if alerts := alertsFrom(lines...); len(alerts) > 0 {
			got = alerts[0].file
		}
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func auditEvent(pid int) string {
	id := fmt.Sprintf("msg=audit(1759924101.112:%d): ", 100000+pid)
	return fmt.Sprintf("type=SYSCALL %sarch=c000003e syscall=257 a0=ffffff9c pid=%d key=\"honeytoken\"\n", id, pid) +
		"type=CWD " + id + "cwd=\"/opt/honeytokens\"\n" +
		"type=PATH " + id + "name=\"AWS.txt\" nametype=NORMAL\n" +
		"type=PROCTITLE " + id + "proctitle=636174\n"
}

func TestFollowSurvivesRotation(t *testing.T) {
	stubUsers(t)
	log := filepath.Join(t.TempDir(), "audit.log")
	write := func(path, text string, flags int) {
		t.Helper()
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|flags, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(text); err != nil {
			t.Fatal(err)
		}
	}
	rename := func(to string) {
		t.Helper()
		if err := os.Rename(log, to); err != nil {
			t.Fatal(err)
		}
	}
	pids := make(chan string, 100)
	expect := func(want string) {
		t.Helper()
		select {
		case got := <-pids:
			if got != want {
				t.Fatalf("got pid %s, want %s", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no alert for pid %s", want)
		}
	}

	write(log, auditEvent(1), 0) // before we start: must not alert
	done := make(chan error, 1)
	go func() { done <- follow(log, func(a *alert) { pids <- a.pid }) }()
	time.Sleep(200 * time.Millisecond) // let it open the log and seek to the end

	// Another key, and a PATH with no SYSCALL, must not alert.
	write(log, strings.ReplaceAll(auditEvent(90), `key="honeytoken"`, `key="other" comm="honeytoken"`), os.O_APPEND)
	write(log, strings.SplitAfterN(auditEvent(91), "\n", 2)[1], os.O_APPEND)
	write(log, "node=server1 "+strings.ReplaceAll(strings.TrimSpace(auditEvent(2)), "\n", "\nnode=server1 ")+"\n", os.O_APPEND)
	expect("2")

	// Rename with a late write to the old log, a gap, then a replacement.
	old := log + ".1"
	rename(old)
	write(old, auditEvent(3)+"type=SYSCALL msg=au", os.O_APPEND)
	expect("3")
	write(log, auditEvent(4)+auditEvent(5), 0)
	expect("4")
	expect("5")

	// Replacement exists but is empty while the writer still uses the old log.
	rename(log + ".2")
	write(log, "", 0)
	time.Sleep(700 * time.Millisecond)
	write(log+".2", auditEvent(6), os.O_APPEND)
	expect("6")
	write(log, auditEvent(7)+auditEvent(8)+"half a line", os.O_APPEND)
	expect("7")
	expect("8")

	time.Sleep(700 * time.Millisecond)
	write(log, auditEvent(9), os.O_TRUNC)
	expect("9")

	select {
	case err := <-done:
		t.Fatalf("follow stopped: %v", err)
	default:
	}
}

func TestPlantNeverOverwrites(t *testing.T) {
	root := t.TempDir()
	plant := func() (string, error) {
		cmd := exec.Command("bash", "plant_honeytokens.sh")
		cmd.Env = append(os.Environ(), "HONEY_ROOT="+root)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	env := filepath.Join(root, "opt/internal-api/.env")

	if out, err := plant(); err != nil {
		t.Fatalf("first run: %v\n%s", err, out)
	}
	if info, err := os.Stat(env); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("new bait: %v %v", info, err)
	}
	if out, err := plant(); err != nil || strings.Count(out, "already planted") != 5 {
		t.Fatalf("second run: %v\n%s", err, out)
	}

	if err := os.WriteFile(env, []byte("REAL=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(env, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := plant(); err == nil || !strings.Contains(out, "refusing to overwrite") {
		t.Fatalf("real file: %v\n%s", err, out)
	}
	data, _ := os.ReadFile(env)
	info, err := os.Stat(env)
	if err != nil || string(data) != "REAL=1\n" || info.Mode().Perm() != 0o600 {
		t.Fatalf("real file changed: %q %v %v", data, info, err)
	}

	// A dangling symlink must not create its target.
	target := filepath.Join(root, "target")
	if err := os.Remove(env); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, env); err != nil {
		t.Fatal(err)
	}
	if out, err := plant(); err == nil {
		t.Fatalf("symlink accepted:\n%s", out)
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("symlink followed: %v", err)
	}
}

// one builds a single tagged event and summarizes it.
func one(syscall, name string) *alert {
	const id = " msg=audit(1759924101.112:1): "
	alerts := alertsFrom(
		"type=SYSCALL"+id+"arch=c000003e "+syscall,
		"type=PATH"+id+`name="`+name+`" nametype=NORMAL`,
	)
	if len(alerts) == 0 {
		return nil
	}
	return alerts[0]
}

func TestKeyAndWatchesMustMatch(t *testing.T) {
	stubUsers(t)
	const ours = `syscall=257 a0=ffffff9c a2=0 key="honeytoken"`
	cases := []struct {
		syscall, name string
		want          bool
	}{
		{ours, "/opt/honeytokens/AWS_PRODUCTION_KEYS.txt", true},
		{ours, "/opt/honeytokens/new-file", true}, // directory watch
		{ours, "/opt/honeytokens", true},
		{ours, "/opt/internal-api/.env", true},
		{ours, "/opt/internal-api/.env.bak", false},
		{ours, "/opt/honeytokens-old/x", false},
		{ours, "/opt/app/AWS_PRODUCTION_KEYS.txt", false},
		{`syscall=257 key="other"`, "/opt/internal-api/.env", false},
		{`syscall=257 key="honeytoken2"`, "/opt/internal-api/.env", false},
		{`syscall=257 comm="honeytoken" key=(null)`, "/opt/internal-api/.env", false},
	}
	for _, c := range cases {
		if got := one(c.syscall, c.name) != nil; got != c.want {
			t.Errorf("%s %s: alert = %v, want %v", c.syscall, c.name, got, c.want)
		}
	}
	if len(watches) != 6 {
		t.Errorf("watches from honeywatch.rules = %v, want 6", watches)
	}
}

func TestReusedSerial(t *testing.T) {
	data, err := os.ReadFile("samples/audit.log")
	if err != nil {
		t.Fatal(err)
	}
	stubUsers(t)
	log := strings.ReplaceAll(string(data), ":1350)", ":1201)")
	alerts := alertsFrom(strings.Split(log, "\n")...)
	if len(alerts) != 4 {
		t.Fatalf("got %d alerts, want 4", len(alerts))
	}
	for i, want := range []int64{1759924101, 1759924501} {
		if got := alerts[i].time.Unix(); got != want {
			t.Errorf("alert %d at %d, want %d", i, got, want)
		}
	}
}

func TestNodePrefix(t *testing.T) {
	stubUsers(t)
	var lines []string
	for _, node := range []string{"server1", "server2"} { // same ids on both hosts
		readFromFile("samples/audit.log", func(line string) {
			lines = append(lines, "node="+node+" "+line)
		})
	}
	if n := len(alertsFrom(lines...)); n != 8 {
		t.Errorf("got %d alerts, want 8", n)
	}
}

func TestEffectiveUser(t *testing.T) {
	stubUsers(t)
	for ids, want := range map[string]string{
		"auid=1000 uid=1000 euid=0": "alice/root",
		"auid=1000 uid=1001":        "alice/bob", // no euid recorded
	} {
		a := one(ids+` key="honeytoken"`, "/opt/internal-api/.env")
		if got := a.user + "/" + a.effectiveUser; got != want {
			t.Errorf("%s: got %s, want %s", ids, got, want)
		}
	}
}

func TestActionSeverity(t *testing.T) {
	stubUsers(t)
	cases := []struct{ syscall, action, severity string }{
		// Read-only. The other arguments look like flags, to catch a wrong index.
		{"syscall=2 a0=241 a1=0 a2=241", "open", "HIGH"},
		{"syscall=257 a0=ffffff9c a1=241 a2=80000 a3=241", "open", "HIGH"}, // O_CLOEXEC
		{"syscall=257", "open", "HIGH"},
		// Destructive.
		{"syscall=2 a0=0 a1=241 a2=0", "truncate", "CRITICAL"},
		{"syscall=257 a0=ffffff9c a1=0 a2=241 a3=0", "truncate", "CRITICAL"},
		{"syscall=257 a0=ffffff9c a1=0 a2=200 a3=0", "truncate", "CRITICAL"},
		{"syscall=257 a0=ffffff9c a1=0 a2=441 a3=0", "write", "CRITICAL"}, // append
		{"syscall=85", "truncate", "CRITICAL"},
		{"syscall=82", "rename", "CRITICAL"},
		{"syscall=264", "rename", "CRITICAL"},
		{"syscall=316", "rename", "CRITICAL"},
		// arm64. The last arch= wins over the x86_64 default in one().
		{"arch=c00000b7 syscall=35", "delete", "CRITICAL"},
		{"arch=c00000b7 syscall=38", "rename", "CRITICAL"},
		{"arch=c00000b7 syscall=276", "rename", "CRITICAL"},
		{"arch=c00000b7 syscall=221", "execute", "CRITICAL"},
		{"arch=c00000b7 syscall=56 a0=ffffff9c a1=241 a2=0", "open", "HIGH"},
		{"arch=c00000b7 syscall=56 a0=ffffff9c a1=0 a2=241", "truncate", "CRITICAL"},
		{"arch=c00000b7 syscall=59", "other", "HIGH"},  // pipe2, execve on x86_64
		{"arch=c00000b7 syscall=263", "other", "HIGH"}, // unlinkat on x86_64
		{"arch=40000003 syscall=87", "other", "HIGH"},  // i386, no table
	}
	for _, c := range cases {
		a := one(c.syscall+` comm="mystery" key="honeytoken"`, "/opt/internal-api/.env")
		if a.action != c.action || a.severity != c.severity {
			t.Errorf("%s: got %s %s, want %s %s", c.syscall, a.action, a.severity, c.action, c.severity)
		}
	}
}

func TestFollowFlags(t *testing.T) {
	for _, c := range []struct {
		file, report string
		ok           bool
	}{
		{"", "", true},
		{"audit.log", "", true},
		{"-", "", false},
		{"", "incident.md", false},
	} {
		if err := checkFollowFlags(c.file, c.report); (err == nil) != c.ok {
			t.Errorf("file=%q report=%q: %v", c.file, c.report, err)
		}
	}
}

func TestPendingIsBounded(t *testing.T) {
	stubUsers(t)
	n := 0
	as := newAssembler(func(*alert) { n++ })
	const total = maxPending + 500
	for pid := 0; pid < total; pid++ {
		lines := strings.SplitAfter(auditEvent(pid), "\n")
		for _, line := range lines[:3] { // no PROCTITLE: never finished
			as.add(line)
			as.add(strings.ReplaceAll(line, "audit(17", "audit(16")[:60]) // no key: not kept
		}
		if len(as.pending) > maxPending {
			t.Fatalf("%d events pending, limit %d", len(as.pending), maxPending)
		}
	}
	if n != 500 {
		t.Errorf("%d alerts before the end, want 500", n)
	}
	as.flushIdle(0)
	if n != total {
		t.Errorf("%d alerts, want %d", n, total)
	}

	// One event that never ends must not grow without limit either.
	lines := strings.SplitAfter(auditEvent(1), "\n")
	as.add(lines[0])
	for i := 0; i < 2*maxPending; i++ {
		as.add(lines[2])
	}
	if len(as.pending) != 0 || n != total+1 {
		t.Errorf("endless event: %d pending, %d alerts", len(as.pending), n-total)
	}
}

func TestEachLine(t *testing.T) {
	var got []string
	input := "a\n" + strings.Repeat("x", 3*maxLine) + "\nb\n\nlast"
	if err := eachLine(strings.NewReader(input), func(l string) { got = append(got, l) }); err != nil {
		t.Fatal(err)
	}
	want := []string{"a\n", strings.Repeat("x", maxLine), "b\n", "\n", "last"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got %d lines, want %d", len(got), len(want))
	}
}
