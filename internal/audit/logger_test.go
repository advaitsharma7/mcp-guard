package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWriteStampsTimeAndEndsWithNewline(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger(&buf)
	l.now = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }
	if err := l.Write(Entry{Event: EventToken, Decision: DecisionGranted, ClientID: "a", Scopes: []string{"tools:x/*"}}); err != nil {
		t.Fatal(err)
	}
	line := buf.String()
	if !strings.HasSuffix(line, "\n") || strings.Count(line, "\n") != 1 {
		t.Fatalf("want exactly one newline-terminated line, got %q", line)
	}
	var e Entry
	if err := json.Unmarshal([]byte(line), &e); err != nil {
		t.Fatal(err)
	}
	if !e.Time.Equal(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)) || e.ClientID != "a" {
		t.Errorf("entry = %+v", e)
	}
}

func TestWriteKeepsExplicitTime(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger(&buf)
	ts := time.Date(2020, 5, 5, 0, 0, 0, 0, time.UTC)
	_ = l.Write(Entry{Time: ts, Event: EventRequest, Decision: DecisionAllowed})
	if !strings.Contains(buf.String(), `"ts":"2020-05-05T00:00:00Z"`) {
		t.Errorf("explicit time lost: %s", buf.String())
	}
}

func TestConcurrentWritesDoNotInterleave(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger(&buf)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = l.Write(Entry{Event: EventRequest, Decision: DecisionAllowed, Tool: strings.Repeat("x", 200)})
			}
		}()
	}
	wg.Wait()
	sc := bufio.NewScanner(&buf)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	n := 0
	for sc.Scan() {
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("corrupt line %d: %v", n, err)
		}
		n++
	}
	if n != 1000 {
		t.Errorf("got %d lines, want 1000", n)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestWriteReportsWriterErrors(t *testing.T) {
	if err := NewLogger(failWriter{}).Write(Entry{Event: EventRequest, Decision: DecisionAllowed}); err == nil {
		t.Error("expected the write error to surface")
	}
}

func TestOpenAppendsAndRestrictsPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	for i := 0; i < 2; i++ {
		l, err := Open(path, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := l.Write(Entry{Event: EventRequest, Decision: DecisionAllowed}); err != nil {
			t.Fatal(err)
		}
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := os.ReadFile(path)
	if strings.Count(string(data), "\n") != 2 {
		t.Errorf("reopen should append; file:\n%s", data)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", info.Mode().Perm())
	}
}

func TestOpenFailsForUnwritablePath(t *testing.T) {
	if _, err := Open(filepath.Join(t.TempDir(), "missing-dir", "a.jsonl"), false); err == nil {
		t.Error("expected an error")
	}
}

func TestCloseIsIdempotentAndSafeForStdout(t *testing.T) {
	l, _ := Open("-", false)
	if err := l.Close(); err != nil {
		t.Errorf("close stdout logger: %v", err)
	}
	f, _ := Open(filepath.Join(t.TempDir(), "a.jsonl"), false)
	_ = f.Close()
	if err := f.Close(); err != nil {
		t.Errorf("second close: %v", err)
	}
}
