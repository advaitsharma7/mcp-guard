package sse

import (
	"bufio"
	"errors"
	"io"
	"strings"
)

// ErrEventTooLarge is returned when one event exceeds the reader's limit.
var ErrEventTooLarge = errors.New("sse: event exceeds size limit")

// Reader parses an SSE stream into events.
type Reader struct {
	r   *bufio.Reader
	max int
}

// NewReader reads events from r. No single event may exceed maxEventBytes.
// A trailing event that is not followed by a blank line is discarded when the
// stream ends, as the SSE specification says.
func NewReader(r io.Reader, maxEventBytes int) *Reader {
	return &Reader{r: bufio.NewReader(r), max: maxEventBytes}
}

// readLine returns the next line without its terminator. Lines end in \n,
// \r\n or a lone \r. It returns io.EOF only when no bytes remain.
func (r *Reader) readLine(budget int) (string, error) {
	var sb strings.Builder
	for {
		b, err := r.r.ReadByte()
		if err != nil {
			if err == io.EOF && sb.Len() > 0 {
				return "", io.ErrUnexpectedEOF
			}
			return "", err
		}
		switch b {
		case '\n':
			return sb.String(), nil
		case '\r':
			if next, err := r.r.Peek(1); err == nil && next[0] == '\n' {
				_, _ = r.r.ReadByte()
			}
			return sb.String(), nil
		}
		if sb.Len() >= budget {
			return "", ErrEventTooLarge
		}
		sb.WriteByte(b)
	}
}

// Next returns the next event, or io.EOF at the end of the stream.
func (r *Reader) Next() (*Event, error) {
	var ev Event
	var data []string
	used := 0
	for {
		line, err := r.readLine(r.max - used)
		if err != nil {
			if err == io.ErrUnexpectedEOF {
				err = io.EOF // incomplete final line: discard
			}
			return nil, err
		}
		used += len(line) + 1
		if used > r.max {
			return nil, ErrEventTooLarge
		}
		if line == "" {
			if ev.empty() {
				// A stray blank line, or a block of unknown fields: nothing
				// to dispatch. Start over with the budget restored.
				ev, data, used = Event{}, nil, 0
				continue
			}
			if ev.HasData {
				ev.Data = strings.Join(data, "\n")
			}
			return &ev, nil
		}
		if rest, ok := strings.CutPrefix(line, ":"); ok {
			ev.Comments = append(ev.Comments, rest)
			continue
		}
		name, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch name {
		case "data":
			ev.HasData = true
			data = append(data, value)
		case "id":
			ev.ID = value
		case "event":
			ev.Name = value
		case "retry":
			ev.Retry = value
		}
	}
}

// empty reports whether nothing the Event can carry has been seen.
func (e *Event) empty() bool {
	return e.ID == "" && e.Name == "" && e.Retry == "" && !e.HasData && len(e.Comments) == 0
}
