package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Limits on the memory of requests being processed (spec 10.5). A batch costs a
// few times its size in memory while it's decoded and stored, and a page of
// records a few times its size while it's encoded and sent, so without these
// one account's parallel requests could exhaust the server's memory. Variables
// so tests can change them.
var (
	BodyBudget       int64 = 32 << 20 // bytes of bodies of authenticated writes, all accounts together
	AnonBodyBudget   int64 = 4 << 20  // bytes of bodies of account creations, which need no token
	ResponseBudget   int64 = 72 << 20 // bytes of record pages and bundles being sent, all accounts together
	WritesPerAccount       = 4        // authenticated writes per account at once
	ReadsPerAccount        = 4        // record reads per account at once
	GateWait               = 5 * time.Second

	// A body must arrive, and a page be taken, at this rate at least (after
	// TransferGrace), or the request is cut off and its memory released.
	MinTransferRate int64 = 64 << 10 // bytes per second; with the 60 s server timeout, slow links still get a full minute
	TransferGrace         = 10 * time.Second
)

// responseFactor is the memory a page of records costs per byte of it: the
// records, their base64 text and the encoded response.
const responseFactor = 3

type budget int

const (
	bodies budget = iota
	anonBodies
	responses
)

func (b budget) limit() int64 {
	switch b {
	case bodies:
		return BodyBudget
	case anonBodies:
		return AnonBodyBudget
	}
	return ResponseBudget
}

// share is how much of a budget one account (or, for account creation, one
// client network) may hold, so a few can't take all of it.
func (b budget) share() int64 {
	switch b {
	case bodies, anonBodies:
		return b.limit() / 4
	}
	return b.limit() / 3
}

// holder is an account or client network holding part of a budget.
type holder struct {
	b   budget
	key string
}

type slotKind int

const (
	writeSlot slotKind = iota
	readSlot
)

type slotKey struct {
	kind    slotKind
	account int64
}

// gate reserves request memory: slots per account, and bytes per budget.
type gate struct {
	mu      sync.Mutex
	used    [3]int64
	usedBy  map[holder]int64
	slots   map[slotKey]int
	changed chan struct{} // closed and replaced whenever something is released
}

func newGate() *gate {
	return &gate{usedBy: map[holder]int64{}, slots: map[slotKey]int{}, changed: make(chan struct{})}
}

// gateErr says why a reservation failed.
type gateErr int

const (
	gateOK gateErr = iota
	gateAccountBusy
	gateServerBusy
	gateGone
)

// wait calls try (under the lock) until it succeeds, for up to GateWait.
func (g *gate) wait(ctx context.Context, try func() gateErr) gateErr {
	var timer *time.Timer
	for {
		g.mu.Lock()
		why := try()
		ch := g.changed
		g.mu.Unlock()
		if why == gateOK {
			return gateOK
		}
		if timer == nil {
			timer = time.NewTimer(GateWait)
			defer timer.Stop()
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return gateGone
		case <-timer.C:
			return why
		}
	}
}

func (g *gate) notify() {
	close(g.changed)
	g.changed = make(chan struct{})
}

// slot takes one of max slots of a kind for an account.
func (g *gate) slot(ctx context.Context, kind slotKind, account int64, max int) (func(), gateErr) {
	k := slotKey{kind, account}
	why := g.wait(ctx, func() gateErr {
		if g.slots[k] >= max {
			return gateAccountBusy
		}
		g.slots[k]++
		return gateOK
	})
	if why != gateOK {
		return nil, why
	}
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.slots[k]--; g.slots[k] <= 0 {
			delete(g.slots, k)
		}
		g.notify()
	}, gateOK
}

// reserve takes n more bytes of a budget for a request that holds held already.
// A request larger than the budget, or than its holder's share, may run alone.
func (g *gate) reserve(ctx context.Context, by holder, held, n int64) gateErr {
	b := by.b
	return g.wait(ctx, func() gateErr {
		if mine := g.usedBy[by]; mine > held && mine+n > b.share() {
			return gateAccountBusy
		}
		if g.used[b] > held && g.used[b]+n > b.limit() {
			return gateServerBusy
		}
		g.used[b] += n
		g.usedBy[by] += n
		return gateOK
	})
}

func (g *gate) give(by holder, n int64) {
	if n == 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.used[by.b] -= n
	if g.usedBy[by] -= n; g.usedBy[by] <= 0 {
		delete(g.usedBy, by)
	}
	g.notify()
}

// A body read's errors when its memory couldn't be reserved.
var (
	errBusy        = errors.New("the server is busy")
	errAccountBusy = errors.New("the account has too much under way")
)

// reservingBody reserves memory for a body as it arrives, so a client that
// declares a large body and sends it slowly holds only what it has sent.
type reservingBody struct {
	io.ReadCloser
	ctx  context.Context
	g    *gate
	by   holder
	held int64
	err  error
}

func (rb *reservingBody) Read(p []byte) (int, error) {
	if rb.err != nil {
		return 0, rb.err
	}
	n, err := rb.ReadCloser.Read(p)
	if n > 0 {
		switch rb.g.reserve(rb.ctx, rb.by, rb.held, int64(n)) {
		case gateOK:
		case gateAccountBusy:
			rb.err = errAccountBusy
			return 0, rb.err
		default:
			rb.err = errBusy
			return 0, rb.err
		}
		rb.held += int64(n)
	}
	return n, err
}

// transferDeadline is when a transfer of n bytes, started now, must be done:
// at MinTransferRate after TransferGrace, and never later than the server's
// own read and write timeouts (spec 10.5) would allow.
func transferDeadline(n int64) time.Time {
	d := TransferGrace + time.Duration(n/max(MinTransferRate, 1))*time.Second
	return time.Now().Add(min(d, 60*time.Second))
}

func writeBusy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", strconv.Itoa(5))
	writeError(w, http.StatusServiceUnavailable, "unavailable", "The server is busy. Try again shortly.")
}

func answerGate(w http.ResponseWriter, why gateErr) {
	switch why {
	case gateAccountBusy:
		writeLimited(w, time.Second)
	case gateServerBusy:
		writeBusy(w)
	}
}

// limitBody wraps a handler that reads a body of up to limit() bytes.
// Authenticated requests take one of their account's write slots first. The
// body's memory is reserved as it arrives (anonymous ones from their own
// budget), and it must arrive at MinTransferRate, so slow senders can't hold
// memory others need. The handler's own checks run before it reads the body.
func (h *API) limitBody(anonymous bool, limit func() int64, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		by := holder{anonBodies, h.app.WideKey(r)}
		if !anonymous {
			by = holder{bodies, accountLockKey(current(r).AccountID)}
			release, why := h.gate.slot(r.Context(), writeSlot, current(r).AccountID, WritesPerAccount)
			if why != gateOK {
				answerGate(w, why)
				return
			}
			defer release()
		}
		http.NewResponseController(w).SetReadDeadline(transferDeadline(limit()))
		rb := &reservingBody{ReadCloser: r.Body, ctx: r.Context(), g: h.gate, by: by}
		defer func() { h.gate.give(by, rb.held) }()
		r.Body = rb
		next(w, r)
	}
}

// limitSlot wraps a write without a large body: it takes one of the account's write slots.
func (h *API) limitSlot(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		release, why := h.gate.slot(r.Context(), writeSlot, current(r).AccountID, WritesPerAccount)
		if why != gateOK {
			answerGate(w, why)
			return
		}
		defer release()
		next(w, r)
	}
}

// limitRead wraps a handler that sends pages of records or the bundle: it takes one
// of the account's read slots, and the handler reserves the page with reservePage.
func (h *API) limitRead(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		release, why := h.gate.slot(r.Context(), readSlot, current(r).AccountID, ReadsPerAccount)
		if why != gateOK {
			answerGate(w, why)
			return
		}
		defer release()
		next(w, r)
	}
}

// reservePage reserves the memory of sending a page of size bytes and sets the
// deadline for the client to take it. It answers itself when it returns nil.
func (h *API) reservePage(w http.ResponseWriter, r *http.Request, size int64) (release func()) {
	n := size * responseFactor
	by := holder{responses, accountLockKey(current(r).AccountID)}
	if why := h.gate.reserve(r.Context(), by, 0, n); why != gateOK {
		answerGate(w, why)
		return nil
	}
	http.NewResponseController(w).SetWriteDeadline(transferDeadline(size * 4 / 3))
	return func() { h.gate.give(by, n) }
}
