package detect

import (
	"strings"
	"testing"
)

const benchClean = "The quarterly report is ready. Revenue grew in every region and the support queue shrank. "

func benchRedactor(b *testing.B) *Redactor {
	b.Helper()
	r, err := New(Options{})
	if err != nil {
		b.Fatal(err)
	}
	return r
}

func BenchmarkStringClean1KB(b *testing.B) {
	r := benchRedactor(b)
	text := strings.Repeat(benchClean, 11)
	b.SetBytes(int64(len(text)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.String(text)
	}
}

func BenchmarkStringWithSecrets1KB(b *testing.B) {
	r := benchRedactor(b)
	text := strings.Repeat(benchClean, 9) + " mail jane@example.com key AKIAIOSFODNN7EXAMPLE card 4111 1111 1111 1111 call 415-555-0132"
	b.SetBytes(int64(len(text)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.String(text)
	}
}

func BenchmarkValueNested(b *testing.B) {
	r := benchRedactor(b)
	v := map[string]any{
		"content": []any{
			map[string]any{"type": "text", "text": benchClean + "jane@example.com"},
			map[string]any{"type": "text", "text": benchClean},
		},
		"isError": false,
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.Value(v)
	}
}
