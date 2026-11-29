package sse

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"testing"
	"testing/iotest"
)

func parseAll(r io.Reader) ([]Event, error) {
	var out []Event
	sr := NewReader(r, 1<<16)
	for {
		ev, err := sr.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		out = append(out, *ev)
	}
}

// FuzzReader checks three properties on arbitrary input: no panics, the
// result does not depend on how the stream is chunked, and events survive a
// write/read round trip.
func FuzzReader(f *testing.F) {
	for _, seed := range []string{
		"", "data: x\n\n", "id: 1\r\ndata: a\r\ndata: b\r\n\r\n", ": c\n\n", "data\n\n", "\r\r\r", "retry: 5\n\ndata:\n\n",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		whole, wholeErr := parseAll(bytes.NewReader(in))
		chunked, chunkedErr := parseAll(iotest.OneByteReader(bytes.NewReader(in)))
		if (wholeErr == nil) != (chunkedErr == nil) || !reflect.DeepEqual(whole, chunked) {
			t.Fatalf("chunking changed the result for %q:\n whole   %+v (%v)\n chunked %+v (%v)", in, whole, wholeErr, chunked, chunkedErr)
		}
		var buf bytes.Buffer
		for _, e := range whole {
			if err := e.Write(&buf); err != nil {
				t.Fatal(err)
			}
		}
		again, err := parseAll(&buf)
		if err != nil || !reflect.DeepEqual(again, whole) {
			t.Fatalf("round trip changed events for %q:\n first  %+v\n second %+v (%v)", in, whole, again, err)
		}
	})
}
