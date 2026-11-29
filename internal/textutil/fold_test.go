package textutil

import "testing"

func TestIndexFold(t *testing.T) {
	tests := []struct {
		s, sub string
		want   int
	}{
		{"hello AWS world", "aws", 6},
		{"Aws", "aws", 0},
		{"no match here", "aws", -1},
		{"", "aws", -1},
		{"aw", "aws", -1},
		{"xxPassWord", "password", 2},
		{"anything", "", 0},
	}
	for _, tc := range tests {
		if got := IndexFold(tc.s, tc.sub); got != tc.want {
			t.Errorf("IndexFold(%q,%q) = %d, want %d", tc.s, tc.sub, got, tc.want)
		}
	}
}

func TestContainsAnyFold(t *testing.T) {
	if !ContainsAnyFold("Set the TOKEN", "secret", "token") {
		t.Error("expected a match on the second candidate")
	}
	if ContainsAnyFold("nothing here", "secret", "token") {
		t.Error("unexpected match")
	}
	if ContainsAnyFold("anything") {
		t.Error("no candidates can never match")
	}
}

func BenchmarkIndexFoldMiss4KB(b *testing.B) {
	text := make([]byte, 4096)
	for i := range text {
		text[i] = 'a' + byte(i%7)
	}
	s := string(text)
	b.SetBytes(int64(len(s)))
	for i := 0; i < b.N; i++ {
		IndexFold(s, "instruction")
	}
}
