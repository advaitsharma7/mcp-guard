package sse

import (
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
)

func readAll(t *testing.T, r io.Reader, max int) []Event {
	t.Helper()
	var out []Event
	sr := NewReader(r, max)
	for {
		ev, err := sr.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		out = append(out, *ev)
	}
}

func TestReadBasicEvents(t *testing.T) {
	in := "id: 1\nevent: message\ndata: {\"a\":1}\n\ndata: second\n\n"
	got := readAll(t, strings.NewReader(in), 1024)
	want := []Event{
		{ID: "1", Name: "message", Data: `{"a":1}`, HasData: true},
		{Data: "second", HasData: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestReadMultilineDataAndSpacing(t *testing.T) {
	got := readAll(t, strings.NewReader("data: a\ndata:b\ndata:  c\n\n"), 1024)
	if len(got) != 1 || got[0].Data != "a\nb\n c" {
		t.Errorf("got %+v", got)
	}
}

func TestReadLineEndings(t *testing.T) {
	for name, in := range map[string]string{
		"LF":    "data: x\n\n",
		"CRLF":  "data: x\r\n\r\n",
		"CR":    "data: x\r\r",
		"mixed": "data: x\r\n\n",
	} {
		got := readAll(t, strings.NewReader(in), 1024)
		if len(got) != 1 || got[0].Data != "x" {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

func TestReadCommentsKeepAlivesAndPrimingEvents(t *testing.T) {
	got := readAll(t, strings.NewReader(": keep-alive\n\nid: abc\ndata:\n\nretry: 500\n\n"), 1024)
	want := []Event{
		{Comments: []string{" keep-alive"}},
		{ID: "abc", HasData: true},
		{Retry: "500"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestReadFieldWithoutColonAndUnknownFields(t *testing.T) {
	got := readAll(t, strings.NewReader("data\nfoo: bar\n\n"), 1024)
	if len(got) != 1 || !got[0].HasData || got[0].Data != "" {
		t.Errorf("got %+v", got)
	}
}

func TestReadSkipsBlankLinesBetweenEvents(t *testing.T) {
	got := readAll(t, strings.NewReader("\n\ndata: a\n\n\n\ndata: b\n\n"), 1024)
	if len(got) != 2 {
		t.Errorf("got %+v", got)
	}
}

func TestReadDiscardsTrailingIncompleteEvent(t *testing.T) {
	got := readAll(t, strings.NewReader("data: done\n\ndata: cut off"), 1024)
	if len(got) != 1 || got[0].Data != "done" {
		t.Errorf("got %+v", got)
	}
	got = readAll(t, strings.NewReader("data: done\n\ndata: no blank line\n"), 1024)
	if len(got) != 1 {
		t.Errorf("event without blank line should be discarded: %+v", got)
	}
}

func TestReadSurvivesArbitraryChunking(t *testing.T) {
	in := "id: 1\r\ndata: {\"jsonrpc\":\"2.0\",\r\ndata: \"id\":1}\r\n\r\n: ping\n\ndata: tail\n\n"
	whole := readAll(t, strings.NewReader(in), 1024)
	oneByte := readAll(t, iotest.OneByteReader(strings.NewReader(in)), 1024)
	half := readAll(t, iotest.HalfReader(strings.NewReader(in)), 1024)
	dataErr := readAll(t, iotest.DataErrReader(strings.NewReader(in)), 1024)
	for name, got := range map[string][]Event{"one byte": oneByte, "half": half, "data+err": dataErr} {
		if !reflect.DeepEqual(got, whole) {
			t.Errorf("%s chunking changed the result:\n got %+v\nwant %+v", name, got, whole)
		}
	}
	if len(whole) != 3 || whole[0].Data != "{\"jsonrpc\":\"2.0\",\n\"id\":1}" {
		t.Errorf("unexpected parse: %+v", whole)
	}
}

func TestReadEnforcesEventSizeLimit(t *testing.T) {
	sr := NewReader(strings.NewReader("data: "+strings.Repeat("x", 100)+"\n\n"), 50)
	if _, err := sr.Next(); !errors.Is(err, ErrEventTooLarge) {
		t.Errorf("err = %v", err)
	}
	// Many small lines add up to a large event too.
	sr = NewReader(strings.NewReader(strings.Repeat("data: xxxx\n", 20)+"\n"), 50)
	if _, err := sr.Next(); !errors.Is(err, ErrEventTooLarge) {
		t.Errorf("multi-line err = %v", err)
	}
}

func TestReadPropagatesReaderErrors(t *testing.T) {
	boom := errors.New("boom")
	sr := NewReader(io.MultiReader(strings.NewReader("data: x\n"), iotest.ErrReader(boom)), 1024)
	if _, err := sr.Next(); !errors.Is(err, boom) {
		t.Errorf("err = %v", err)
	}
}

func TestWriteThenReadRoundTrip(t *testing.T) {
	events := []Event{
		{ID: "1", Name: "message", Data: "a\nb\n\nc", HasData: true},
		{Comments: []string{" ping"}},
		{Data: "", HasData: true},
	}
	var b strings.Builder
	for _, e := range events {
		if err := e.Write(&b); err != nil {
			t.Fatal(err)
		}
	}
	got := readAll(t, strings.NewReader(b.String()), 1024)
	if !reflect.DeepEqual(got, events) {
		t.Errorf("got %+v\nwant %+v", got, events)
	}
}

func TestReadIgnoresBlocksWithOnlyUnknownFields(t *testing.T) {
	got := readAll(t, strings.NewReader("00\nfoo: bar\n\ndata: real\n\n"), 1024)
	if len(got) != 1 || got[0].Data != "real" {
		t.Errorf("got %+v", got)
	}
}
