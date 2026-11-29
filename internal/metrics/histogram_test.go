package metrics

import (
	"strings"
	"testing"
	"time"
)

func TestHistogramBucketsAreCumulative(t *testing.T) {
	h := newHistogram("lat_seconds", "Latency.", []float64{0.01, 0.1, 1})
	for _, d := range []time.Duration{5 * time.Millisecond, 10 * time.Millisecond, 50 * time.Millisecond, 2 * time.Second} {
		h.observe(d)
	}
	var b strings.Builder
	h.writeTo(&b)
	want := "# HELP lat_seconds Latency.\n# TYPE lat_seconds histogram\n" +
		"lat_seconds_bucket{le=\"0.01\"} 2\n" + // 5ms and exactly 10ms fall in le=0.01
		"lat_seconds_bucket{le=\"0.1\"} 3\n" +
		"lat_seconds_bucket{le=\"1\"} 3\n" +
		"lat_seconds_bucket{le=\"+Inf\"} 4\n" +
		"lat_seconds_sum 2.065\n" +
		"lat_seconds_count 4\n"
	if b.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", b.String(), want)
	}
}

func TestEmptyHistogram(t *testing.T) {
	h := newHistogram("e_seconds", "E.", []float64{1})
	var b strings.Builder
	h.writeTo(&b)
	if !strings.Contains(b.String(), "e_seconds_count 0\n") || !strings.Contains(b.String(), `le="+Inf"} 0`) {
		t.Errorf("got %s", b.String())
	}
}
