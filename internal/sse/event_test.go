package sse

import (
	"strings"
	"testing"
)

func encode(t *testing.T, e Event) string {
	t.Helper()
	var b strings.Builder
	if err := e.Write(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestWriteFullEvent(t *testing.T) {
	got := encode(t, Event{ID: "7", Name: "message", Retry: "1000", Data: "line1\nline2", HasData: true, Comments: []string{" hello"}})
	want := ": hello\nid: 7\nevent: message\nretry: 1000\ndata: line1\ndata: line2\n\n"
	if got != want {
		t.Errorf("got %q want %q", got, want)
	}
}

func TestWriteEmptyDataAndNoData(t *testing.T) {
	if got := encode(t, Event{ID: "1", HasData: true}); got != "id: 1\ndata: \n\n" {
		t.Errorf("empty data: %q", got)
	}
	if got := encode(t, Event{ID: "1"}); got != "id: 1\n\n" {
		t.Errorf("no data: %q", got)
	}
}

func TestWriteStripsLineBreaksFromFields(t *testing.T) {
	got := encode(t, Event{ID: "a\nevent: evil", Name: "x\r\ndata: injected", HasData: true, Data: "ok"})
	if strings.Count(got, "\n") != 4 || strings.Contains(got, "\nevent: evil") || strings.Contains(got, "\ndata: injected") {
		t.Errorf("field injection possible: %q", got)
	}
}
