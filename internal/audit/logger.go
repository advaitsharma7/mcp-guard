package audit

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// Logger appends entries to a JSON Lines stream. It is safe for concurrent use.
type Logger struct {
	mu     sync.Mutex
	w      io.Writer
	syncFn func() error // nil when records are not fsynced
	closer io.Closer    // nil when the destination is not ours to close
	now    func() time.Time
}

// NewLogger writes to w. It never closes w.
func NewLogger(w io.Writer) *Logger {
	return &Logger{w: w, now: time.Now}
}

// Write appends one record, stamping the time if the entry has none. Each
// record is a single write so lines from concurrent callers never interleave.
func (l *Logger) Write(e Entry) error {
	if e.Time.IsZero() {
		e.Time = l.now().UTC()
	}
	line, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("audit: encode entry: %w", err)
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.w.Write(line); err != nil {
		return fmt.Errorf("audit: write: %w", err)
	}
	if l.syncFn != nil {
		if err := l.syncFn(); err != nil {
			return fmt.Errorf("audit: fsync: %w", err)
		}
	}
	return nil
}

// Open returns a Logger for path, creating the file with mode 0600 and
// appending to it if it exists. The path "-" means standard output. With
// fsync set every record is flushed to disk before Write returns.
func Open(path string, fsync bool) (*Logger, error) {
	if path == "-" {
		return &Logger{w: os.Stdout, now: time.Now}, nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open log: %w", err)
	}
	l := &Logger{w: f, closer: f, now: time.Now}
	if fsync {
		l.syncFn = f.Sync
	}
	return l, nil
}

// Close releases the underlying file, if the Logger opened one.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closer == nil {
		return nil
	}
	err := l.closer.Close()
	l.closer = nil
	return err
}
