package metrics

import (
	"strings"
	"sync"
	"testing"
)

func render(c *counterVec) string {
	var b strings.Builder
	c.writeTo(&b)
	return b.String()
}

func TestCounterVecRendersSortedLabelledSeries(t *testing.T) {
	c := newCounterVec("t_total", "Test.", "decision")
	c.add(1, "denied")
	c.add(2, "allowed")
	c.add(1, "allowed")
	want := "# HELP t_total Test.\n# TYPE t_total counter\n" +
		`t_total{decision="allowed"} 3` + "\n" +
		`t_total{decision="denied"} 1` + "\n"
	if got := render(c); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestCounterVecWithTwoLabelsAndEscaping(t *testing.T) {
	c := newCounterVec("r_total", "R.", "detector", "direction")
	c.add(4, `we"ird\`+"\n", "request")
	if got := render(c); !strings.Contains(got, `r_total{detector="we\"ird\\\n",direction="request"} 4`) {
		t.Errorf("bad escaping: %s", got)
	}
}

func TestCounterVecWithoutLabels(t *testing.T) {
	c := newCounterVec("n_total", "N.")
	c.add(1)
	c.add(1)
	if got := render(c); !strings.Contains(got, "\nn_total 2\n") {
		t.Errorf("got %s", got)
	}
}

func TestCounterVecPanicsOnWrongLabelCount(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("expected a panic for a label arity mismatch")
		}
	}()
	newCounterVec("x", "x", "a").add(1)
}

func TestCounterVecConcurrentIncrements(t *testing.T) {
	c := newCounterVec("c_total", "C.", "k")
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				c.add(1, "same")
			}
		}()
	}
	wg.Wait()
	if got := render(c); !strings.Contains(got, `c_total{k="same"} 32000`) {
		t.Errorf("lost increments: %s", got)
	}
}
