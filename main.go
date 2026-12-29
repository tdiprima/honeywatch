// honeywatch — turn raw auditd honeytoken events into readable alerts.
//
// Usage:
//
//	sudo honeywatch                  # query auditd for events tagged "honeytoken"
//	honeywatch --file audit.log      # read raw audit records from a file
//	cat audit.log | honeywatch --file -   # read from stdin
//	honeywatch --syslog              # also send each alert to syslog
//	honeywatch --report incident.md  # also write a Markdown incident report
//	sudo honeywatch --follow         # watch the audit log live and alert as it happens
//
// An audit *event* is several *records* that share the same id, e.g.
//
//	type=SYSCALL msg=audit(1696780042.123:456): ... comm="cat" ... key="honeytoken"
//	type=PATH    msg=audit(1696780042.123:456): ... name="/opt/honeytokens/x" ...
//
// We group records by that id, then pull the interesting fields out of each.
package main

import (
	"bufio"
	"bytes"
	_ "embed"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/syslog"
	"os"
	"os/exec"
	"os/user"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	auditKey   = "honeytoken"
	auditLog   = "/var/log/audit/audit.log"
	timeLayout = "2006-01-02 15:04:05"

	maxPending = 1000      // unfinished events held, and records held per event
	maxLine    = 64 * 1024 // far above the kernel's limit of about 9 KB per record
)

//go:embed honeywatch.rules
var rulesFile string

// The paths our audit rules watch. A directory watch covers everything below it.
var watches = parseWatches(rulesFile)

// What kind of tool touched the file? Keyed by the process name (comm=).
var toolKinds = map[string]string{
	"cat": "viewer", "less": "viewer", "more": "viewer", "head": "viewer", "tail": "viewer",
	"grep": "search", "rg": "search", "find": "search", "strings": "search",
	"vim": "editor", "vi": "editor", "nano": "editor", "vim.basic": "editor",
	"cp": "copy", "scp": "copy", "rsync": "copy", "tar": "copy", "zip": "copy",
	"python": "script", "python3": "script", "perl": "script", "bash": "script", "sh": "script",
	"curl": "exfil", "wget": "exfil", "nc": "exfil", "base64": "exfil",
}

// syscallTable describes the syscalls of one CPU architecture, by number.
type syscallTable struct {
	actions map[string]string // what the action was; anything else is "other"
	flagArg map[string]string // which argument of an open holds its flags
	// Which arguments hold the directory that relative paths start from. None
	// means always the CWD. Syscalls not listed are treated as using a0.
	dirArgs map[string][]string
}

// Keyed by the arch= field. Other architectures get "other" for every action.
var syscallTables = map[string]syscallTable{
	"c000003e": { // x86_64
		actions: map[string]string{
			"0": "read", "2": "open", "257": "open", "4": "stat", "6": "stat", "262": "stat",
			"1": "write", "82": "rename", "87": "delete", "263": "delete",
			"264": "rename", "316": "rename", "76": "truncate", "77": "truncate", "85": "truncate",
			"90": "chmod", "268": "chmod", "92": "chown", "260": "chown", "188": "setxattr",
			"59": "execute", "322": "execute",
		},
		flagArg: map[string]string{"2": "a1", "257": "a2"},
		dirArgs: map[string][]string{
			"2": nil, "4": nil, "6": nil, "21": nil, "59": nil, "76": nil, // open stat lstat access execve truncate
			"82": nil, "83": nil, "84": nil, "85": nil, "86": nil, "87": nil, // rename mkdir rmdir creat link unlink
			"88": nil, "89": nil, "90": nil, "92": nil, "94": nil, // symlink readlink chmod chown lchown
			"132": nil, "188": nil, "189": nil, "197": nil, "198": nil, "235": nil, // utime (l)setxattr (l)removexattr utimes
			"264": {"a0", "a2"}, "265": {"a0", "a2"}, "316": {"a0", "a2"}, // renameat linkat renameat2
			"266": {"a1"}, // symlinkat
		},
	},
	"c00000b7": { // arm64
		actions: map[string]string{
			"63": "read", "56": "open", "79": "stat", "64": "write",
			"38": "rename", "276": "rename", "35": "delete", "45": "truncate", "46": "truncate",
			"53": "chmod", "54": "chown", "5": "setxattr", "221": "execute", "281": "execute",
		},
		flagArg: map[string]string{"56": "a2"},
		dirArgs: map[string][]string{
			"5": nil, "6": nil, "14": nil, "15": nil, "45": nil, "221": nil, // (l)setxattr (l)removexattr truncate execve
			"37": {"a0", "a2"}, "38": {"a0", "a2"}, "276": {"a0", "a2"}, // linkat renameat renameat2
			"36": {"a1"}, // symlinkat
		},
	},
}

// Which actions are worse than a plain read.
var highRiskActions = map[string]bool{
	"write": true, "truncate": true, "rename": true, "delete": true, "chmod": true,
	"chown": true, "setxattr": true, "execute": true,
}

// Matches: type=SYSCALL msg=audit(1696780042.123:456): rest of line
// with an optional node=HOST in front.
var recordRE = regexp.MustCompile(`^(?:node=(\S+)\s+)?type=(\w+) msg=audit\(([\d.]+):(\d+)\):\s*(.*)`)

// Matches key=value pairs where value may be quoted: pid=123 or comm="cat"
var fieldRE = regexp.MustCompile(`(\w+)=("[^"]*"|\S+)`)

// lookupUser resolves a uid to a login name. A variable so tests can stub it.
var lookupUser = func(uid string) (string, error) {
	u, err := user.LookupId(uid)
	if err != nil {
		return "", err
	}
	return u.Username, nil
}

type record struct {
	typ    string
	fields map[string]string
}

type event struct {
	id      string
	time    time.Time
	seen    time.Time // when we last read a record for it
	records []record
}

type alert struct {
	time          time.Time
	file          string
	user          string
	effectiveUser string
	process       string
	exe           string
	pid           string
	action        string
	kind          string
	success       string
	severity      string
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

// ---------------------------------------------------------------------------
// Reading input
// ---------------------------------------------------------------------------

// readFromAuditd asks ausearch for every raw record tagged with our key.
func readFromAuditd(onLine func(string)) {
	cmd := exec.Command("ausearch", "-k", auditKey, "--raw")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if errors.Is(err, exec.ErrNotFound) {
		fatalf("ausearch not found. Is auditd installed? (sudo apt install auditd)")
	}
	if err != nil {
		fatalf("ausearch failed: %v", err)
	}
	if err := eachLine(stdout, onLine); err != nil {
		fatalf("ausearch failed: %v", err)
	}
	err = cmd.Wait()
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		fatalf("ausearch failed: %v", err)
	}
	if err != nil && !strings.Contains(strings.ToLower(stderr.String()), "no matches") {
		fatalf("ausearch failed: %s", strings.TrimSpace(stderr.String()))
	}
}

func readFromFile(path string, onLine func(string)) {
	var r io.Reader = os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			fatalf("%v", err)
		}
		defer f.Close()
		r = f
	}
	if err := eachLine(r, onLine); err != nil {
		fatalf("%v", err)
	}
}

// eachLine streams lines to onLine, cutting off anything beyond maxLine.
func eachLine(r io.Reader, onLine func(string)) error {
	reader := bufio.NewReaderSize(r, maxLine)
	tooLong := false // discarding the tail of an oversized line
	for {
		chunk, err := reader.ReadSlice('\n')
		if len(chunk) > 0 && !tooLong {
			onLine(string(chunk))
		}
		tooLong = err == bufio.ErrBufferFull
		if err == io.EOF {
			return nil
		}
		if err != nil && !tooLong {
			return err
		}
	}
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

// parseWatches lists the paths of the "-w PATH ... -k honeytoken" rules.
func parseWatches(rules string) []string {
	var paths []string
	for _, line := range strings.Split(rules, "\n") {
		f := strings.Fields(line)
		if len(f) >= 4 && f[0] == "-w" && f[len(f)-2] == "-k" && f[len(f)-1] == auditKey {
			paths = append(paths, path.Clean(f[1]))
		}
	}
	return paths
}

func isWatched(p string) bool {
	for _, w := range watches {
		if p == w || strings.HasPrefix(p, w+"/") {
			return true
		}
	}
	return false
}

// parseFields turns `pid=123 comm="cat"` into {"pid": "123", "comm": "cat"}.
func parseFields(text string) map[string]string {
	fields := map[string]string{}
	for _, m := range fieldRE.FindAllStringSubmatch(text, -1) {
		fields[m[1]] = strings.Trim(m[2], `"`)
		// The kernel hex-encodes paths with spaces or control characters, and
		// leaves them unquoted. Quote keeps control characters out of alerts.
		if (m[1] == "name" || m[1] == "cwd") && m[2][0] != '"' {
			if raw, err := hex.DecodeString(m[2]); err == nil {
				fields[m[1]] = strings.Trim(strconv.Quote(string(raw)), `"`)
			}
		}
	}
	return fields
}

// header identifies the event a record belongs to. Serials restart at boot and
// differ per host, so the id is node, full timestamp and serial together.
type header struct {
	id   string
	time time.Time
	typ  string
	rest string // the fields after the header, not parsed yet
}

func parseHeader(line string) (header, bool) {
	m := recordRE.FindStringSubmatch(strings.TrimSpace(line))
	if m == nil {
		return header{}, false
	}
	node, typ, timestamp, serial, rest := m[1], m[2], m[3], m[4], m[5]
	return header{node + " " + timestamp + ":" + serial, parseTimestamp(timestamp), typ, rest}, true
}

// assembler groups records into events and hands over an alert for each finished
// event that touched the bait. It holds only unfinished events with our key.
type assembler struct {
	pending  map[string]*event
	onAlert  func(*alert)
	parsed   bool // some line was an audit record
	unparsed bool // some line was not
}

func newAssembler(onAlert func(*alert)) *assembler {
	return &assembler{pending: map[string]*event{}, onAlert: onAlert}
}

func (as *assembler) add(line string) {
	h, ok := parseHeader(line)
	if !ok {
		as.unparsed = as.unparsed || strings.TrimSpace(line) != ""
		return
	}
	as.parsed = true

	// The kernel writes the call record first, and only it has the key.
	ev := as.pending[h.id]
	if ev == nil && !isCall(h.typ) {
		return
	}
	fields := parseFields(h.rest)
	if ev == nil {
		if fields["key"] != auditKey {
			return
		}
		if len(as.pending) >= maxPending {
			as.flushOldest()
		}
		ev = &event{id: h.id, time: h.time}
		as.pending[h.id] = ev
	}
	ev.records = append(ev.records, record{h.typ, fields})
	ev.seen = time.Now()
	// auditd ends each event with a PROCTITLE (or EOE) record.
	if h.typ == "PROCTITLE" || h.typ == "EOE" || len(ev.records) >= maxPending {
		as.flush(ev)
	}
}

func (as *assembler) flush(ev *event) {
	delete(as.pending, ev.id)
	if a := summarize(ev); a != nil {
		as.onAlert(a)
	}
}

func (as *assembler) flushOldest() {
	var oldest *event
	for _, ev := range as.pending {
		if oldest == nil || ev.seen.Before(oldest.seen) {
			oldest = ev
		}
	}
	as.flush(oldest)
}

// flushIdle hands over events that got no new record for at least d.
func (as *assembler) flushIdle(d time.Duration) {
	var idle []*event
	for _, ev := range as.pending {
		if time.Since(ev.seen) >= d {
			idle = append(idle, ev)
		}
	}
	sort.Slice(idle, func(i, j int) bool { return idle[i].id < idle[j].id })
	for _, ev := range idle {
		as.flush(ev)
	}
}

// isCall reports whether a record type carries the audit key and the process.
// io_uring operations log URINGOP in place of SYSCALL.
func isCall(typ string) bool {
	return typ == "SYSCALL" || typ == "URINGOP"
}

// parseTimestamp turns "1696780042.123" into a local time.
func parseTimestamp(s string) time.Time {
	secs, frac, _ := strings.Cut(s, ".")
	sec, _ := strconv.ParseInt(secs, 10, 64)
	var nsec int64
	if frac != "" {
		frac = (frac + "000000000")[:9]
		nsec, _ = strconv.ParseInt(frac, 10, 64)
	}
	return time.Unix(sec, nsec)
}

// usesCWD reports whether relative paths in this syscall start at the CWD, as
// opposed to a directory descriptor we cannot look up. Unsure means false.
func usesCWD(syscall map[string]string) bool {
	table, ok := syscallTables[syscall["arch"]]
	if !ok {
		return false
	}
	args, ok := table.dirArgs[syscall["syscall"]]
	if !ok {
		args = []string{"a0"}
	}
	for _, arg := range args {
		// AT_FDCWD (-100), as 32 or 64 bits
		if syscall[arg] != "ffffff9c" && syscall[arg] != "ffffffffffffff9c" {
			return false
		}
	}
	return true
}

// baitPath picks the bait path an event touched, or "" if there is none.
// Targets win over PARENT directories, and known paths over unresolved ones.
func baitPath(ev *event, syscall map[string]string) string {
	cwd := ""
	for _, r := range ev.records {
		if r.typ == "CWD" {
			cwd = r.fields["cwd"]
		}
	}
	canResolve := path.IsAbs(cwd) && usesCWD(syscall)

	best, bestRank := "", 0
	for _, r := range ev.records {
		name, ok := r.fields["name"]
		if r.typ != "PATH" || !ok {
			continue
		}
		noName := name == "" || name == "(null)" // descriptor-only call, e.g. fchmod
		rank := 2
		switch {
		case path.IsAbs(name):
			name = path.Clean(name)
		case canResolve && !noName:
			name = path.Join(cwd, name)
		default:
			name = "unresolved:" + name
			rank = 1
		}
		if rank == 2 && !isWatched(name) {
			continue
		}
		if r.fields["nametype"] != "PARENT" {
			rank += 2
		}
		if rank >= bestRank {
			best, bestRank = name, rank
		}
	}
	return best
}

// classifyAction names what the syscall did. Watch rules log the open and not
// the writes after it, so the open flags are the only sign of a write.
func classifyAction(syscall map[string]string) string {
	table := syscallTables[syscall["arch"]] // empty if unsupported
	number := syscall["syscall"]
	action, ok := table.actions[number]
	if !ok {
		return "other"
	}
	if action != "open" {
		return action
	}
	flags, err := strconv.ParseUint(syscall[table.flagArg[number]], 16, 64)
	switch {
	case err != nil:
		return "open"
	case flags&0x200 != 0: // O_TRUNC
		return "truncate"
	case flags&3 != 0: // O_WRONLY or O_RDWR
		return "write"
	}
	return "open"
}

// summarize pulls the fields a human cares about out of one event.
// It returns nil if the event lacks our audit key or touched no bait path.
func summarize(ev *event) *alert {
	syscall := map[string]string{}
	for _, r := range ev.records {
		if isCall(r.typ) {
			syscall = r.fields
		}
	}
	if syscall["key"] != auditKey {
		return nil
	}

	// Only alert on events that touched one of our bait paths.
	bait := baitPath(ev, syscall)
	if bait == "" {
		return nil
	}

	get := func(key, def string) string {
		if v, ok := syscall[key]; ok {
			return v
		}
		return def
	}

	process := get("comm", "?")
	action := classifyAction(syscall)
	kind, ok := toolKinds[process]
	if !ok {
		kind = "unknown"
	}

	// auid = the user who originally logged in, even if they ran sudo.
	auid, hasAuid := syscall["auid"]
	euid, hasEUID := syscall["euid"]
	if !hasEUID {
		euid, hasEUID = syscall["uid"]
	}
	return &alert{
		time:          ev.time,
		file:          bait,
		user:          username(auid, hasAuid),
		effectiveUser: username(euid, hasEUID),
		process:       process,
		exe:           get("exe", "?"),
		pid:           get("pid", "?"),
		action:        action,
		kind:          kind,
		success:       get("success", "?"),
		severity:      severity(action, kind),
	}
}

// severity: every hit is bad. Modifying, executing, or exfiltrating the bait is worse.
func severity(action, kind string) string {
	if highRiskActions[action] || kind == "exfil" || kind == "copy" {
		return "CRITICAL"
	}
	return "HIGH"
}

// username turns "1000" into "user". Falls back to the raw number.
func username(uid string, present bool) string {
	if !present || uid == "4294967295" { // 4294967295 = unset auid
		return "unknown"
	}
	if _, err := strconv.Atoi(uid); err == nil {
		if name, err := lookupUser(uid); err == nil {
			return name
		}
	}
	return "uid " + uid
}

// ---------------------------------------------------------------------------
// Live mode
// ---------------------------------------------------------------------------

// follow tails the audit log forever. Records for one event arrive over several
// lines, so we collect them by event id and hand the event over once it is
// complete. auditd ends each event with a PROCTITLE (or EOE) record; as a
// safety net we also flush anything that has been waiting more than two seconds.
//
// When the log is rotated or truncated we carry on from the start of the new one.
// shortcut: two rotations, or a truncate and regrow past our offset, within one
// 500ms poll lose records; use inotify or an audisp plugin if logs roll that fast.
func follow(path string, onAlert func(*alert)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { f.Close() }()                     // f changes on rotation
	if _, err := f.Seek(0, io.SeekEnd); err != nil { // only new activity matters
		return err
	}

	as := newAssembler(onAlert)
	reader := bufio.NewReader(f)
	var partial string // a line auditd has not finished writing yet
	var next *os.File  // the replacement log, while we drain the old one
	warned := false
	for {
		chunk, err := reader.ReadString('\n')
		if err != nil && err != io.EOF {
			return err
		}
		if err == io.EOF {
			partial += chunk
			if next != nil { // old log drained
				f.Close()
				f, next = next, nil
				reader.Reset(f)
				partial = ""
				continue
			}
			var restarted bool
			next, restarted, err = checkRotation(f, path)
			if err != nil {
				return err
			}
			if restarted {
				reader.Reset(f)
				partial = ""
			}
			if next != nil || restarted {
				continue
			}
			as.flushIdle(2 * time.Second)
			time.Sleep(500 * time.Millisecond)
			continue
		}
		as.add(partial + chunk)
		partial = ""
		if as.unparsed && !as.parsed && !warned {
			warnUnparsed()
			warned = true
		}
	}
}

func warnUnparsed() {
	fmt.Fprintln(os.Stderr, "honeywatch: warning: input has lines but none parse as audit records; check the log format")
}

// checkRotation compares the open log, read to EOF, with what is at path now.
// It returns the replacement if there is one, or rewinds f if it was truncated.
func checkRotation(f *os.File, path string) (next *os.File, restarted bool, err error) {
	current, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil // mid-rotation, try again next poll
	}
	if err != nil {
		return nil, false, err
	}
	opened, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !os.SameFile(opened, current) {
		if current.Size() == 0 {
			return nil, false, nil // the writer may still be using the old log
		}
		next, err = os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return next, false, err
	}
	offset, err := f.Seek(0, io.SeekCurrent)
	if err != nil || current.Size() >= offset {
		return nil, false, err
	}
	_, err = f.Seek(0, io.SeekStart)
	return nil, true, err
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

func formatAlert(a *alert) string {
	return "🚨 HONEYTOKEN TRIGGERED\n" +
		"\n" +
		fmt.Sprintf("File:     %s\n", a.file) +
		fmt.Sprintf("User:     %s (running as %s)\n", a.user, a.effectiveUser) +
		fmt.Sprintf("Process:  %s (%s)\n", a.process, a.exe) +
		fmt.Sprintf("Action:   %s via %s\n", a.action, a.kind) +
		fmt.Sprintf("PID:      %s\n", a.pid) +
		fmt.Sprintf("Time:     %s\n", a.time.Format(timeLayout)) +
		fmt.Sprintf("Success:  %s\n", a.success) +
		"\n" +
		fmt.Sprintf("Severity: %s\n", a.severity)
}

// syslogWriter is opened on first use: one line per alert, tagged
// "honeywatch", priority auth.crit.
var syslogWriter *syslog.Writer

func sendToSyslog(a *alert) {
	if syslogWriter == nil {
		w, err := syslog.New(syslog.LOG_AUTH|syslog.LOG_CRIT, "honeywatch")
		if err != nil {
			fmt.Fprintf(os.Stderr, "honeywatch: cannot reach syslog: %v\n", err)
			return
		}
		syslogWriter = w
	}
	msg := fmt.Sprintf("HONEYTOKEN %s file=%s user=%s process=%s action=%s pid=%s time=%s",
		a.severity, a.file, a.user, a.process, a.action, a.pid,
		a.time.Format("2006-01-02T15:04:05"))
	if err := syslogWriter.Crit(msg); err != nil {
		fmt.Fprintf(os.Stderr, "honeywatch: syslog write failed: %v\n", err)
	}
}

// writeReport writes a short Markdown incident report.
func writeReport(alerts []*alert, path string) error {
	first, last := alerts[0].time, alerts[len(alerts)-1].time
	worst := "HIGH"
	fileSet, userSet := map[string]bool{}, map[string]bool{}
	for _, a := range alerts {
		fileSet[a.file] = true
		userSet[a.user] = true
		if a.severity == "CRITICAL" {
			worst = "CRITICAL"
		}
	}

	lines := []string{
		"# Honeytoken Incident Report",
		"",
		"Generated: " + time.Now().Format(timeLayout),
		"",
		"## Summary",
		"",
		fmt.Sprintf("- Alerts: %d", len(alerts)),
		"- Highest severity: " + worst,
		fmt.Sprintf("- Window: %s to %s", first.Format(timeLayout), last.Format(timeLayout)),
		"- Users involved: " + strings.Join(sortedKeys(userSet), ", "),
		"- Files touched: " + strings.Join(sortedKeys(fileSet), ", "),
		"",
		"## Timeline",
		"",
		"| Time | User | Process | Action | File | Severity |",
		"|------|------|---------|--------|------|----------|",
	}
	for _, a := range alerts {
		lines = append(lines, fmt.Sprintf("| %s | %s | %s | %s | %s | %s |",
			a.time.Format(timeLayout), a.user, a.process, a.action, a.file, a.severity))
	}
	lines = append(lines,
		"",
		"## Recommended actions",
		"",
		"1. Confirm with each listed user whether the access was expected.",
		"2. Review that user's shell history and other auditd events around the window above.",
		"3. If unexplained, treat the host as compromised and rotate any real credentials it can reach.",
		"",
	)
	return os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o644)
}

func sortedKeys(set map[string]bool) []string {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// checkFollowFlags rejects flags that live mode, which never ends, cannot honor.
func checkFollowFlags(file, report string) error {
	if report != "" {
		return errors.New("--report does not work with --follow; run it without --follow")
	}
	if file == "-" {
		return errors.New("--follow needs a log file, not stdin ('-')")
	}
	return nil
}

func main() {
	var (
		file       string
		followMode bool
		useSyslog  bool
		report     string
	)
	fileHelp := "read raw audit records from `PATH` ('-' for stdin) instead of ausearch"
	flag.StringVar(&file, "file", "", fileHelp)
	flag.StringVar(&file, "f", "", "shorthand for --file")
	flag.BoolVar(&followMode, "follow", false, "tail "+auditLog+" and print alerts as they happen (not with --report or --file -)")
	flag.BoolVar(&useSyslog, "syslog", false, "also send each alert to syslog (auth.crit)")
	flag.StringVar(&report, "report", "", "also write a Markdown incident report to `PATH`")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "Readable alerts from auditd honeytoken events.\n\nUsage: honeywatch [flags]")
		flag.PrintDefaults()
	}
	flag.Parse()

	if followMode {
		if err := checkFollowFlags(file, report); err != nil {
			fmt.Fprintf(os.Stderr, "honeywatch: %v\n", err)
			os.Exit(2)
		}
		logPath := file
		if logPath == "" {
			logPath = auditLog
		}
		fmt.Printf("honeywatch: watching %s for key '%s'...\n", logPath, auditKey)
		err := follow(logPath, func(a *alert) {
			fmt.Println(formatAlert(a))
			if useSyslog {
				sendToSyslog(a)
			}
		})
		fatalf("honeywatch: %v", err)
	}

	var alerts []*alert
	as := newAssembler(func(a *alert) { alerts = append(alerts, a) })
	if file != "" {
		readFromFile(file, as.add)
	} else {
		readFromAuditd(as.add)
	}
	as.flushIdle(0) // input is over, so nothing pending can grow

	if as.unparsed && !as.parsed {
		warnUnparsed()
		return // "All quiet" would be a false promise
	}

	if len(alerts) == 0 {
		fmt.Println("No honeytoken activity. All quiet.")
		return
	}

	sort.SliceStable(alerts, func(i, j int) bool { return alerts[i].time.Before(alerts[j].time) })
	for _, a := range alerts {
		fmt.Println(formatAlert(a))
		if useSyslog {
			sendToSyslog(a)
		}
	}
	fmt.Printf("%d alert(s).\n", len(alerts))

	if report != "" {
		if err := writeReport(alerts, report); err != nil {
			fatalf("honeywatch: %v", err)
		}
		fmt.Printf("incident report written to %s\n", report)
	}
}
