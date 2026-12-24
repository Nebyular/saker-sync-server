package ratelimit

import (
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLimiter(time.Second, 3)
	l.SetClock(func() time.Time { return now })
	for i := 0; i < 3; i++ {
		if ok, _ := l.Allow("a"); !ok {
			t.Fatalf("event %d refused", i)
		}
	}
	ok, wait := l.Allow("a")
	if ok || wait <= 0 || wait > time.Second {
		t.Fatalf("fourth event: ok=%v wait=%v", ok, wait)
	}
	if ok, _ := l.Allow("b"); !ok {
		t.Fatal("other key refused")
	}
	now = now.Add(time.Second)
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("refilled token refused")
	}
}

func TestLockoutExponential(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLockout(3, 10*time.Minute, 15*time.Minute, 2*time.Hour)
	l.SetClock(func() time.Time { return now })
	lockFor := func() time.Duration {
		var d time.Duration
		for i := 0; i < 3; i++ {
			_, d = l.Fail("k")
		}
		return d
	}
	if d := lockFor(); d != 15*time.Minute {
		t.Fatalf("first lock %v", d)
	}
	if locked, _ := l.Locked("k"); !locked {
		t.Fatal("not locked")
	}
	now = now.Add(16 * time.Minute)
	if locked, _ := l.Locked("k"); locked {
		t.Fatal("still locked")
	}
	if d := lockFor(); d != 30*time.Minute {
		t.Fatalf("second lock %v", d)
	}
	now = now.Add(31 * time.Minute)
	if d := lockFor(); d != time.Hour {
		t.Fatalf("third lock %v", d)
	}
	now = now.Add(61 * time.Minute)
	if d := lockFor(); d != 2*time.Hour {
		t.Fatalf("fourth lock %v", d)
	}
	now = now.Add(121 * time.Minute)
	if d := lockFor(); d != 2*time.Hour {
		t.Fatalf("capped lock %v", d)
	}
	l.Succeed("k")
	if locked, _ := l.Locked("k"); locked {
		t.Fatal("locked after success")
	}
	// Failures outside the window don't add up.
	l.Fail("w")
	l.Fail("w")
	now = now.Add(11 * time.Minute)
	if locked, _ := l.Fail("w"); locked {
		t.Fatal("old failures counted")
	}
}

func TestIPKey(t *testing.T) {
	if k := IPKey(netip.MustParseAddr("2001:db8:1:2:3:4:5:6")); k != "2001:db8:1:2::/64" {
		t.Fatal(k)
	}
	if k := IPKey(netip.MustParseAddr("::ffff:192.0.2.1")); k != "192.0.2.1" {
		t.Fatal(k)
	}
}

// Filling a table with failures from many keys must not lock out keys it never
// saw (security review 2026-12-16, finding 1), but must not free locked keys either.
func TestLockoutFullTable(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLockout(3, 10*time.Minute, 15*time.Minute, 24*time.Hour)
	l.MaxKeys = 100
	l.SetClock(func() time.Time { return now })
	// An attacker locks one key, then floods the table with one failure from each of many keys.
	for range 3 {
		l.Fail("locked")
	}
	for i := range 1000 {
		l.Fail(fmt.Sprintf("flood%d", i))
	}
	if locked, _ := l.Locked("fresh"); locked {
		t.Fatal("a key the table never saw is refused")
	}
	if locked, _ := l.Fail("fresh"); locked {
		t.Fatal("a first failure locks")
	}
	if locked, _ := l.Locked("locked"); !locked {
		t.Fatal("flooding the table freed a locked key")
	}
	// A day later, with the attacker gone, nothing has changed for fresh keys.
	now = now.Add(25 * time.Hour)
	if locked, _ := l.Locked("fresh2"); locked {
		t.Fatal("fresh key refused a day later")
	}

	// Only a table full of locked entries refuses new keys, until the first lock ends.
	now = now.Add(48 * time.Hour)
	for i := range 100 {
		for range 3 {
			l.Fail(fmt.Sprintf("lock%d", i))
		}
	}
	if locked, _ := l.Locked("lock0"); !locked {
		t.Fatal("lock0 not locked")
	}
	if locked, _ := l.Locked("new"); !locked {
		t.Fatal("a table full of locks takes a new key whose failures it can't count")
	}
	if ok, _ := l.Try("new"); ok {
		t.Fatal("Try allowed an attempt it can't count")
	}
	now = now.Add(16 * time.Minute)
	if locked, _ := l.Locked("new"); locked {
		t.Fatal("new key refused after the locks ended")
	}
	if locked, _ := l.Fail("new"); locked {
		t.Fatal("new key's first failure locks")
	}
}

func TestLimiterFullTable(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLimiter(time.Hour, 1)
	l.MaxKeys = 100
	l.SetClock(func() time.Time { return now })
	for i := range 1000 {
		l.Allow(fmt.Sprintf("flood%d", i))
	}
	if ok, _ := l.Allow("fresh"); !ok {
		t.Fatal("a full table refuses a new key")
	}
	if ok, _ := l.Allow("fresh"); ok {
		t.Fatal("second event allowed")
	}
	if len(l.m) > 100 {
		t.Fatalf("table grew to %d", len(l.m))
	}
}

// Concurrent attempts are counted before they're checked.
func TestLockoutTry(t *testing.T) {
	l := NewLockout(5, time.Hour, time.Hour, time.Hour)
	var wg sync.WaitGroup
	var allowed atomic.Int32
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _ := l.Try("k"); ok {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := allowed.Load(); n != 5 {
		t.Fatalf("%d attempts allowed, want 5", n)
	}
	if locked, _ := l.Locked("k"); !locked {
		t.Fatal("not locked")
	}
	l.Succeed("k")
	if ok, _ := l.Try("k"); !ok {
		t.Fatal("refused after success")
	}
}

func TestNetKey(t *testing.T) {
	if k := NetKey(netip.MustParseAddr("2001:db8:1:2:3:4:5:6")); k != "2001:db8:1::/48" {
		t.Fatal(k)
	}
	if k := NetKey(netip.MustParseAddr("192.0.2.1")); k != "" {
		t.Fatal(k)
	}
}

// Begin reserves attempts: concurrent ones can't pass the threshold, successes
// leave no failure behind, and failures count.
func TestLockoutBegin(t *testing.T) {
	l := NewLockout(5, time.Hour, time.Hour, time.Hour)
	var dones []func(bool)
	for range 5 {
		done, ok, _ := l.Begin("k")
		if !ok {
			t.Fatal("reservation refused below the threshold")
		}
		dones = append(dones, done)
	}
	if _, ok, wait := l.Begin("k"); ok || wait <= 0 {
		t.Fatal("a sixth attempt in progress allowed")
	}
	for _, d := range dones {
		d(false) // all succeeded
	}
	for range 4 {
		done, ok, _ := l.Begin("k")
		if !ok {
			t.Fatal("successes counted as failures")
		}
		done(true)
		done(true) // finishing twice counts once
	}
	if locked, _ := l.Locked("k"); locked {
		t.Fatal("locked after 4 failures")
	}
	done, ok, _ := l.Begin("k")
	if !ok {
		t.Fatal("fifth attempt refused")
	}
	done(true)
	if locked, _ := l.Locked("k"); !locked {
		t.Fatal("not locked after 5 failures")
	}

	var wg sync.WaitGroup
	var allowed atomic.Int32
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if done, ok, _ := l.Begin("c"); ok {
				allowed.Add(1)
				time.Sleep(10 * time.Millisecond)
				done(true)
			}
		}()
	}
	wg.Wait()
	if n := allowed.Load(); n > 5 {
		t.Fatalf("%d concurrent attempts allowed, want at most 5", n)
	}
}

// A table full of locks and attempts in progress refuses new keys without
// scanning every entry each time, and takes them again once an attempt ends.
func TestLockoutFullOfAttemptsIsCheap(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLockout(1, time.Hour, time.Hour, time.Hour)
	l.MaxKeys = 50000
	l.SetClock(func() time.Time { return now })
	var done func(bool)
	for i := range l.MaxKeys {
		if i == 0 {
			done, _, _ = l.Begin("in progress")
			continue
		}
		l.Fail(fmt.Sprintf("k%d", i)) // threshold 1: locked
	}
	if _, ok, _ := l.Begin("new"); ok {
		t.Fatal("a full table took a new key")
	}
	start := time.Now()
	for range 10000 {
		if _, ok, _ := l.Begin("new"); ok {
			t.Fatal("a full table took a new key")
		}
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("10,000 refusals took %v: each scans the table", d)
	}
	done(false) // the attempt succeeded: its entry can go
	if _, ok, _ := l.Begin("new"); !ok {
		t.Fatal("new key refused after an attempt ended")
	}
}
