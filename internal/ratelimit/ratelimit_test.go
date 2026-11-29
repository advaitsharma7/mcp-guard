package ratelimit

import (
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newFake() *fakeClock { return &fakeClock{t: time.Unix(1_800_000_000, 0)} }

func TestBurstThenDeny(t *testing.T) {
	clock := newFake()
	l := newWithClock(1, 3, clock.Now)
	for i := 0; i < 3; i++ {
		if !l.Allow("a") {
			t.Fatalf("call %d within burst was denied", i+1)
		}
	}
	if l.Allow("a") {
		t.Error("call beyond burst was allowed")
	}
}

func TestRefillOverTime(t *testing.T) {
	clock := newFake()
	l := newWithClock(2, 2, clock.Now) // 2 tokens per second
	l.Allow("a")
	l.Allow("a")
	if l.Allow("a") {
		t.Fatal("bucket should be empty")
	}
	clock.Advance(499 * time.Millisecond)
	if l.Allow("a") {
		t.Error("token granted before a full token accrued")
	}
	clock.Advance(2 * time.Millisecond) // 501ms total => 1.002 tokens
	if !l.Allow("a") {
		t.Error("token not granted after refill")
	}
	if l.Allow("a") {
		t.Error("only one token should have accrued")
	}
}

func TestRefillIsCappedAtBurst(t *testing.T) {
	clock := newFake()
	l := newWithClock(10, 3, clock.Now)
	l.Allow("a")
	clock.Advance(time.Hour)
	allowed := 0
	for i := 0; i < 10; i++ {
		if l.Allow("a") {
			allowed++
		}
	}
	if allowed != 3 {
		t.Errorf("allowed %d after a long idle period, want burst of 3", allowed)
	}
}

func TestKeysAreIndependent(t *testing.T) {
	clock := newFake()
	l := newWithClock(1, 1, clock.Now)
	if !l.Allow("a") || l.Allow("a") {
		t.Fatal("key a should allow exactly one")
	}
	if !l.Allow("b") {
		t.Error("key b was throttled by key a")
	}
}

func TestClockGoingBackwardsDoesNotMintTokens(t *testing.T) {
	clock := newFake()
	l := newWithClock(1, 1, clock.Now)
	l.Allow("a")
	clock.Advance(-time.Hour)
	if l.Allow("a") {
		t.Error("backwards clock produced a token")
	}
}

func TestConcurrentUseNeverExceedsBurst(t *testing.T) {
	clock := newFake()
	l := newWithClock(0.000001, 50, clock.Now)
	var wg sync.WaitGroup
	var mu sync.Mutex
	allowed := 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if l.Allow("a") {
					mu.Lock()
					allowed++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if allowed != 50 {
		t.Errorf("allowed %d, want exactly the burst of 50", allowed)
	}
}
