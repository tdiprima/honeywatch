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
	for _, ev := range groupIntoEvents(readFromFile("samples/audit.log")) {
		if a := summarize(ev); a != nil {
			alerts = append(alerts, a)
		}
	}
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
		{"/opt/internal-api/.env", "alice", "root", "open", "editor", "HIGH"},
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
		if a := summarize(groupIntoEvents(lines)[0]); a != nil {
			got = a.file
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

	write(log, auditEvent(2), os.O_APPEND)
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
