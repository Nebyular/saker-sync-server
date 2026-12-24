// Package ratelimit provides keyed token-bucket limits and failure lockouts
// with exponential growth, both with bounded memory.
package ratelimit

import (
	"container/heap"
	"container/list"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// DefaultMaxKeys bounds each table. A full table makes room by forgetting its
// least recently active entry that isn't locked; active lockouts are never
// forgotten, so flooding a table can't free anyone from a lock. Only when every
// entry is locked are new keys refused (fail closed).
const DefaultMaxKeys = 50000

// fullWait is how long a refused new key is told to wait.
const fullWait = time.Minute

// Limiter is a token bucket per key.
type Limiter struct {
	MaxKeys int // table size
	mu      sync.Mutex
	every   rate.Limit
	burst   int
	m       map[string]*list.Element // of *bucket
	lru     list.List                // front: most recently used
	now     func() time.Time
}

type bucket struct {
	key string
	l   *rate.Limiter
}

// NewLimiter allows burst events at once and then one per interval, per key.
func NewLimiter(interval time.Duration, burst int) *Limiter {
	return &Limiter{MaxKeys: DefaultMaxKeys, every: rate.Every(interval), burst: burst, m: map[string]*list.Element{}, now: time.Now}
}

// Allow takes one token for key. If none is left it returns false and how long to wait.
// A full table forgets its least recently used bucket, so new keys are never refused.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	var b *bucket
	if e := l.m[key]; e != nil {
		l.lru.MoveToFront(e)
		b = e.Value.(*bucket)
	} else {
		for len(l.m) >= max(l.MaxKeys, 1) {
			old := l.lru.Back()
			l.lru.Remove(old)
			delete(l.m, old.Value.(*bucket).key)
		}
		b = &bucket{key: key, l: rate.NewLimiter(l.every, l.burst)}
		l.m[key] = l.lru.PushFront(b)
	}
	r := b.l.ReserveN(now, 1)
	if !r.OK() {
		return false, time.Minute
	}
	if d := r.DelayFrom(now); d > 0 {
		r.CancelAt(now)
		return false, d
	}
	return true, 0
}

// Lockout counts failures per key. After Threshold failures within Window the
// key is locked for Base, doubling with each further lock up to Max. A success
// clears the key.
type Lockout struct {
	MaxKeys   int // table size
	Threshold int
	Window    time.Duration
	Base      time.Duration
	Max       time.Duration

	mu     sync.Mutex
	m      map[string]*lockState
	lru    list.List // of *lockState, the entries that aren't locked; front: most recently active
	locked lockHeap  // the locked entries, the first to end on top
	now    func() time.Time
}

type lockState struct {
	key     string
	fails   []time.Time
	pending int // attempts reserved by Begin and not yet finished
	until   time.Time
	level   int
	lastAt  time.Time
	elem    *list.Element // in lru, or nil
	heapIdx int           // in locked, if elem is nil
}

// lockHeap orders locked entries by the end of their lock (container/heap).
type lockHeap []*lockState

func (h lockHeap) Len() int           { return len(h) }
func (h lockHeap) Less(i, j int) bool { return h[i].until.Before(h[j].until) }
func (h lockHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIdx, h[j].heapIdx = i, j
}
func (h *lockHeap) Push(x any) {
	s := x.(*lockState)
	s.heapIdx = len(*h)
	*h = append(*h, s)
}
func (h *lockHeap) Pop() any {
	old := *h
	s := old[len(old)-1]
	old[len(old)-1] = nil
	*h = old[:len(old)-1]
	return s
}

// NewLockout makes a lockout table.
func NewLockout(threshold int, window, base, maxLock time.Duration) *Lockout {
	return &Lockout{MaxKeys: DefaultMaxKeys, Threshold: threshold, Window: window, Base: base, Max: maxLock, m: map[string]*lockState{}, now: time.Now}
}

// SetClock replaces the clock, for tests.
func (l *Lockout) SetClock(f func() time.Time) { l.mu.Lock(); l.now = f; l.mu.Unlock() }

// SetClock replaces the clock, for tests.
func (l *Limiter) SetClock(f func() time.Time) { l.mu.Lock(); l.now = f; l.mu.Unlock() }

// Locked reports whether key is locked and for how long. A key the table
// doesn't hold is locked only if the table is full of locked entries, since
// then its failures couldn't be counted.
func (l *Lockout) Locked(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	s := l.m[key]
	if s == nil {
		if len(l.m) >= max(l.MaxKeys, 1) && l.evictable(now) == nil {
			return true, fullWait
		}
		return false, 0
	}
	if now.Before(s.until) {
		return true, s.until.Sub(now)
	}
	return false, 0
}

// Fail records a failure and reports whether the key is now locked.
func (l *Lockout) Fail(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	locked, d, _ := l.fail(l.now(), key)
	return locked, d
}

// Try is Locked and Fail in one step, for checks that take long (Argon2): it
// refuses a locked key, and otherwise counts this attempt as a failure before
// it's checked, so concurrent attempts can't all pass before any fails. Call
// Succeed if the attempt succeeds. ok is false if the attempt must be refused.
func (l *Lockout) Try(key string) (ok bool, wait time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if s := l.m[key]; s != nil && now.Before(s.until) {
		return false, s.until.Sub(now)
	}
	if _, _, counted := l.fail(now, key); !counted {
		return false, fullWait
	}
	return true, 0
}

// Begin reserves an attempt for key, for checks that take long (Argon2): it
// refuses a locked key, and a key whose failures plus attempts in progress
// already reach the threshold, so concurrent attempts can't all pass before any
// fails. Each reservation must be finished with done(failed): a failed attempt
// then counts as a failure; a successful one leaves no trace (call Succeed to
// clear the key's failures as well).
func (l *Lockout) Begin(key string) (done func(failed bool), ok bool, wait time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	s := l.m[key]
	if s != nil {
		if now.Before(s.until) {
			return nil, false, s.until.Sub(now)
		}
		recent := 0
		for _, t := range s.fails {
			if now.Sub(t) < l.Window {
				recent++
			}
		}
		if recent+s.pending >= l.Threshold {
			return nil, false, time.Second // attempts in progress decide
		}
		l.touch(now, s)
	} else if s = l.add(now, key); s == nil {
		return nil, false, fullWait
	}
	s.pending++
	var once sync.Once
	return func(failed bool) {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.m[key] == s && s.pending > 0 {
				s.pending--
			}
			if failed {
				l.fail(l.now(), key)
			}
		})
	}, true, 0
}

// fail records a failure. counted is false if the table had no room.
func (l *Lockout) fail(now time.Time, key string) (locked bool, d time.Duration, counted bool) {
	s := l.m[key]
	if s != nil {
		l.touch(now, s)
	} else if s = l.add(now, key); s == nil {
		return true, fullWait, false
	}
	// The level decays: a day without failures starts again from the base.
	if !s.lastAt.IsZero() && now.Sub(s.lastAt) > 24*time.Hour {
		s.level = 0
	}
	s.lastAt = now
	kept := s.fails[:0]
	for _, t := range s.fails {
		if now.Sub(t) < l.Window {
			kept = append(kept, t)
		}
	}
	s.fails = append(kept, now)
	if len(s.fails) >= l.Threshold {
		d := l.Base << s.level
		if d > l.Max || d <= 0 {
			d = l.Max
		} else {
			s.level++
		}
		s.until = now.Add(d)
		s.fails = s.fails[:0]
		if s.elem != nil {
			l.lru.Remove(s.elem)
			s.elem = nil
			heap.Push(&l.locked, s)
		} else {
			heap.Fix(&l.locked, s.heapIdx)
		}
		return true, d, true
	}
	return false, 0, true
}

// Succeed clears a key's failures.
func (l *Lockout) Succeed(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if s := l.m[key]; s != nil {
		l.remove(s)
	}
}

func (l *Lockout) remove(s *lockState) {
	if s.elem != nil {
		l.lru.Remove(s.elem)
	} else {
		heap.Remove(&l.locked, s.heapIdx)
	}
	delete(l.m, s.key)
}

// add makes an entry, or returns nil if the table is full and none can go.
func (l *Lockout) add(now time.Time, key string) *lockState {
	if len(l.m) >= max(l.MaxKeys, 1) {
		old := l.evictable(now)
		if old == nil {
			return nil
		}
		l.remove(old)
	}
	s := &lockState{key: key}
	s.elem = l.lru.PushFront(s)
	l.m[key] = s
	return s
}

// touch marks an entry as the most recently active one.
func (l *Lockout) touch(now time.Time, s *lockState) {
	l.unlock(now)
	if s.elem != nil {
		l.lru.MoveToFront(s.elem)
	}
}

// unlock moves entries whose lock has ended back among those that can be forgotten.
func (l *Lockout) unlock(now time.Time) {
	for len(l.locked) > 0 && !now.Before(l.locked[0].until) {
		s := heap.Pop(&l.locked).(*lockState)
		s.elem = l.lru.PushBack(s)
	}
}

// evictable returns the least recently active entry that isn't locked and has
// no attempt in progress, or nil if there is none. Locked entries aren't
// looked at, so a table full of them costs nothing; entries with an attempt in
// progress are few, since requests are.
func (l *Lockout) evictable(now time.Time) *lockState {
	l.unlock(now)
	for e := l.lru.Back(); e != nil; e = e.Prev() {
		if s := e.Value.(*lockState); s.pending == 0 {
			return s
		}
	}
	return nil
}

// IPKey groups IPv6 addresses by /64, since one client usually holds a whole /64,
// and loopback addresses, since any local program can use all of 127.0.0.0/8.
func IPKey(a netip.Addr) string {
	a = a.Unmap()
	if a.IsLoopback() {
		return "loopback"
	}
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}

// NetKey groups IPv6 addresses by /48, the usual size of one site's allocation,
// for a coarser limit over many /64s. It is empty for IPv4.
func NetKey(a netip.Addr) string {
	a = a.Unmap()
	if !a.Is6() {
		return ""
	}
	p, _ := a.Prefix(48)
	return p.String()
}
