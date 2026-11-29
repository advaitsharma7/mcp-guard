package metrics

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// counterVec is a set of monotonically increasing counters distinguished by
// label values. Lookups take a read lock; increments are atomic.
type counterVec struct {
	name   string
	help   string
	labels []string

	mu     sync.RWMutex
	series map[string]*atomic.Uint64 // key: label values joined by \xff
}

func newCounterVec(name, help string, labels ...string) *counterVec {
	return &counterVec{name: name, help: help, labels: labels, series: map[string]*atomic.Uint64{}}
}

// add increases the counter for the given label values by n.
func (c *counterVec) add(n uint64, values ...string) {
	if len(values) != len(c.labels) {
		panic(fmt.Sprintf("metrics: %s expects %d label values, got %d", c.name, len(c.labels), len(values)))
	}
	key := strings.Join(values, "\xff")
	c.mu.RLock()
	ctr, ok := c.series[key]
	c.mu.RUnlock()
	if !ok {
		c.mu.Lock()
		if ctr, ok = c.series[key]; !ok {
			ctr = new(atomic.Uint64)
			c.series[key] = ctr
		}
		c.mu.Unlock()
	}
	ctr.Add(n)
}

// escapeLabel escapes a label value per the exposition format.
func escapeLabel(v string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v)
}

func (c *counterVec) writeTo(w io.Writer) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", c.name, c.help, c.name)
	c.mu.RLock()
	keys := make([]string, 0, len(c.series))
	for k := range c.series {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		var pairs []string
		for i, v := range strings.Split(k, "\xff") {
			if len(c.labels) > 0 {
				pairs = append(pairs, fmt.Sprintf(`%s="%s"`, c.labels[i], escapeLabel(v)))
			}
		}
		labels := ""
		if len(pairs) > 0 {
			labels = "{" + strings.Join(pairs, ",") + "}"
		}
		fmt.Fprintf(w, "%s%s %d\n", c.name, labels, c.series[k].Load())
	}
	c.mu.RUnlock()
}
