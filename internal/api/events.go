package api

import (
	"errors"
	"sync"
)

// Hub tracks event-stream subscribers per account (spec 7.8) and enforces the
// connection limits of spec 10.5.
type Hub struct {
	mu       sync.Mutex
	subs     map[int64]map[*subscriber]struct{}
	total    int
	perAcct  int
	maxTotal int
	closed   chan struct{}
	once     sync.Once
}

type subscriber struct {
	device string
	ch     chan int64
}

var (
	errAccountStreams = errors.New("too many event connections for this account")
	errServerStreams  = errors.New("too many event connections")
)

// NewHub makes a hub with the given limits.
func NewHub(perAccount, total int) *Hub {
	return &Hub{subs: map[int64]map[*subscriber]struct{}{}, perAcct: perAccount, maxTotal: total, closed: make(chan struct{})}
}

func (h *Hub) subscribe(account int64, device string) (*subscriber, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.total >= h.maxTotal {
		return nil, errServerStreams
	}
	if len(h.subs[account]) >= h.perAcct {
		return nil, errAccountStreams
	}
	s := &subscriber{device: device, ch: make(chan int64, 1)}
	if h.subs[account] == nil {
		h.subs[account] = map[*subscriber]struct{}{}
	}
	h.subs[account][s] = struct{}{}
	h.total++
	return s, nil
}

func (h *Hub) unsubscribe(account int64, s *subscriber) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.subs[account][s]; ok {
		delete(h.subs[account], s)
		h.total--
		if len(h.subs[account]) == 0 {
			delete(h.subs, account)
		}
	}
}

// Notify tells an account's other devices that its cursor moved. It never blocks:
// a subscriber that hasn't read the last value gets the newer one instead.
func (h *Hub) Notify(account int64, fromDevice string, cursor int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subs[account] {
		if s.device == fromDevice {
			continue
		}
		select {
		case s.ch <- cursor:
		default:
			select {
			case <-s.ch:
			default:
			}
			s.ch <- cursor
		}
	}
}

// Count returns the number of open streams.
func (h *Hub) Count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.total
}

// Close ends every stream (on shutdown).
func (h *Hub) Close() { h.once.Do(func() { close(h.closed) }) }
