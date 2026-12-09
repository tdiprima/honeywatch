package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
