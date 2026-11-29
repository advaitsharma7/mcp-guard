package sse

import (
	"bytes"
	"io"
	"strings"
)

// Event is one dispatched SSE block.
type Event struct {
	ID    string
	Name  string // the "event:" field
	Retry string
	// Data is the "data:" lines joined with "\n". HasData distinguishes an
	// event with an empty data field from one with no data field at all.
	Data    string
	HasData bool
	// Comments are ":" lines, kept so keep-alives pass through a proxy.
	Comments []string
}

var fieldCleaner = strings.NewReplacer("\r", "", "\n", "")

// Write encodes the event, including the terminating blank line, in a single
// Write call. Line breaks inside id, event and retry values are removed so an
// upstream value can never inject extra fields into the stream.
func (e *Event) Write(w io.Writer) error {
	var buf bytes.Buffer
	for _, c := range e.Comments {
		buf.WriteString(":" + fieldCleaner.Replace(c) + "\n")
	}
	if e.ID != "" {
		buf.WriteString("id: " + fieldCleaner.Replace(e.ID) + "\n")
	}
	if e.Name != "" {
		buf.WriteString("event: " + fieldCleaner.Replace(e.Name) + "\n")
	}
	if e.Retry != "" {
		buf.WriteString("retry: " + fieldCleaner.Replace(e.Retry) + "\n")
	}
	if e.HasData {
		for _, line := range strings.Split(e.Data, "\n") {
			buf.WriteString("data: " + line + "\n")
		}
	}
	buf.WriteString("\n")
	_, err := w.Write(buf.Bytes())
	return err
}
