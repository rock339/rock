package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/rockproxy/rock/internal/dns"
)

// subscriber owns one SSE channel. send and close share a mutex so a publish
// that snapshotted the channel can never race with close(ch).
type subscriber[T any] struct {
	mu     sync.Mutex
	ch     chan T
	closed bool
}

func newSubscriber[T any](buffer int) *subscriber[T] {
	return &subscriber[T]{ch: make(chan T, buffer)}
}

func (s *subscriber[T]) send(v T) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	select {
	case s.ch <- v:
	default:
	}
}

func (s *subscriber[T]) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	close(s.ch)
}

// Event is one server-sent event.
type Event struct {
	ID   int64  `json:"id"`
	Time int64  `json:"time"`
	Type string `json:"type"`
	Data any    `json:"data"`
}

// Bus fans events out to SSE subscribers. Slow subscribers drop events instead
// of blocking the publisher.
type Bus struct {
	mu   sync.Mutex
	next int64
	subs map[int64]*subscriber[Event]
}

func NewBus() *Bus { return &Bus{subs: map[int64]*subscriber[Event]{}} }

func (b *Bus) Publish(typ string, data any) Event {
	b.mu.Lock()
	b.next++
	ev := Event{ID: b.next, Time: time.Now().Unix(), Type: typ, Data: data}
	subs := make([]*subscriber[Event], 0, len(b.subs))
	for _, sub := range b.subs {
		subs = append(subs, sub)
	}
	b.mu.Unlock()
	for _, sub := range subs {
		sub.send(ev)
	}
	return ev
}

func (b *Bus) Subscribe() (<-chan Event, func()) {
	b.mu.Lock()
	b.next++
	id := b.next
	sub := newSubscriber[Event](64)
	b.subs[id] = sub
	b.mu.Unlock()
	return sub.ch, func() {
		b.mu.Lock()
		delete(b.subs, id)
		b.mu.Unlock()
		sub.close()
	}
}

// LogEntry is one process log line.
type LogEntry struct {
	Time    int64  `json:"time"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

// LogHub keeps a bounded log ring and fans lines out to SSE subscribers.
type LogHub struct {
	mu   sync.Mutex
	max  int
	ring []LogEntry
	subs map[int64]*subscriber[LogEntry]
	next int64
}

func NewLogHub(max int) *LogHub {
	if max <= 0 {
		max = 512
	}
	return &LogHub{max: max, subs: map[int64]*subscriber[LogEntry]{}}
}

func (l *LogHub) Add(level, msg string) {
	msg = strings.TrimRight(msg, "\n")
	if msg == "" {
		return
	}
	entry := LogEntry{Time: time.Now().Unix(), Level: level, Message: msg}
	l.mu.Lock()
	l.ring = append(l.ring, entry)
	if len(l.ring) > l.max {
		l.ring = l.ring[len(l.ring)-l.max:]
	}
	subs := make([]*subscriber[LogEntry], 0, len(l.subs))
	for _, sub := range l.subs {
		subs = append(subs, sub)
	}
	l.mu.Unlock()
	for _, sub := range subs {
		sub.send(entry)
	}
}

// Write implements io.Writer so the standard logger can tee into the hub.
func (l *LogHub) Write(p []byte) (int, error) {
	for _, line := range strings.Split(string(p), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		level := "info"
		low := strings.ToLower(line)
		switch {
		case strings.Contains(low, "error") || strings.Contains(low, "failed") || strings.Contains(low, "fatal"):
			level = "error"
		case strings.Contains(low, "warn"):
			level = "warn"
		}
		l.Add(level, line)
	}
	return len(p), nil
}

func (l *LogHub) Recent(n int) []LogEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n <= 0 || n > len(l.ring) {
		n = len(l.ring)
	}
	out := make([]LogEntry, n)
	copy(out, l.ring[len(l.ring)-n:])
	return out
}

func (l *LogHub) Subscribe() ([]LogEntry, <-chan LogEntry, func()) {
	l.mu.Lock()
	l.next++
	id := l.next
	sub := newSubscriber[LogEntry](64)
	l.subs[id] = sub
	recent := make([]LogEntry, len(l.ring))
	copy(recent, l.ring)
	l.mu.Unlock()
	return recent, sub.ch, func() {
		l.mu.Lock()
		delete(l.subs, id)
		l.mu.Unlock()
		sub.close()
	}
}

// DNSLog keeps the recent DNS query ring exposed at /api/v1/dns/log.
type DNSLog struct {
	mu   sync.Mutex
	max  int
	ring []dns.QueryEvent
	subs map[int64]*subscriber[dns.QueryEvent]
	next int64
}

func NewDNSLog(max int) *DNSLog {
	if max <= 0 {
		max = 4096
	}
	return &DNSLog{max: max, subs: map[int64]*subscriber[dns.QueryEvent]{}}
}

func (l *DNSLog) Add(ev dns.QueryEvent) {
	l.mu.Lock()
	l.ring = append(l.ring, ev)
	if len(l.ring) > l.max {
		l.ring = l.ring[len(l.ring)-l.max:]
	}
	subs := make([]*subscriber[dns.QueryEvent], 0, len(l.subs))
	for _, sub := range l.subs {
		subs = append(subs, sub)
	}
	l.mu.Unlock()
	for _, sub := range subs {
		sub.send(ev)
	}
}

func (l *DNSLog) Recent(n int) []dns.QueryEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n <= 0 || n > len(l.ring) {
		n = len(l.ring)
	}
	out := make([]dns.QueryEvent, n)
	copy(out, l.ring[len(l.ring)-n:])
	return out
}

func (l *DNSLog) Subscribe() (<-chan dns.QueryEvent, func()) {
	l.mu.Lock()
	l.next++
	id := l.next
	sub := newSubscriber[dns.QueryEvent](64)
	l.subs[id] = sub
	l.mu.Unlock()
	return sub.ch, func() {
		l.mu.Lock()
		delete(l.subs, id)
		l.mu.Unlock()
		sub.close()
	}
}

// RecordDNS is wired into dns.Handler.OnQuery.
func (s *Server) RecordDNS(ev dns.QueryEvent) {
	if s.dnslog != nil {
		s.dnslog.Add(ev)
	}
}

// handleEvents streams server events.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "internal", "streaming is not supported by this server", nil)
		return
	}
	setSSEHeaders(w)
	ch, cancel := s.events.Subscribe()
	defer cancel()
	fmt.Fprintf(w, "event: hello\ndata: %s\n\n", jsonString(map[string]any{
		"api":            "v1",
		"version":        s.opts.Version,
		"time":           time.Now().Unix(),
		"heartbeat_secs": 15,
	}))
	flusher.Flush()
	keep := time.NewTicker(15 * time.Second)
	defer keep.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			payload, _ := json.Marshal(ev)
			fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.ID, ev.Type, payload)
			flusher.Flush()
		case <-keep.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

// handleLogs streams process logs, replaying the ring first.
func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	level := r.URL.Query().Get("level")
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "internal", "streaming is not supported by this server", nil)
		return
	}
	setSSEHeaders(w)
	recent, ch, cancel := s.logs.Subscribe()
	defer cancel()
	for _, entry := range recent {
		if !levelAllowed(entry.Level, level) {
			continue
		}
		payload, _ := json.Marshal(entry)
		fmt.Fprintf(w, "event: log\ndata: %s\n\n", payload)
	}
	flusher.Flush()
	keep := time.NewTicker(15 * time.Second)
	defer keep.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case entry, ok := <-ch:
			if !ok {
				return
			}
			if !levelAllowed(entry.Level, level) {
				continue
			}
			payload, _ := json.Marshal(entry)
			fmt.Fprintf(w, "event: log\ndata: %s\n\n", payload)
			flusher.Flush()
		case <-keep.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

// handleDNSLog returns the DNS query ring as JSON, or streams it as SSE when
// follow=1 is set.
func (s *Server) handleDNSLog(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	if s.opts.DNS == nil {
		writeError(w, http.StatusNotImplemented, "capability_not_supported", "DNS is not running in this process", nil)
		return
	}
	if r.URL.Query().Get("follow") != "1" {
		writeJSON(w, http.StatusOK, map[string]any{"items": s.dnslog.Recent(queryInt(r, "limit", 200))})
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "internal", "streaming is not supported by this server", nil)
		return
	}
	setSSEHeaders(w)
	ch, cancel := s.dnslog.Subscribe()
	defer cancel()
	fmt.Fprint(w, "event: hello\ndata: {}\n\n")
	flusher.Flush()
	keep := time.NewTicker(15 * time.Second)
	defer keep.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			payload, _ := json.Marshal(ev)
			fmt.Fprintf(w, "event: dns\ndata: %s\n\n", payload)
			flusher.Flush()
		case <-keep.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func setSSEHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
}

func jsonString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func levelAllowed(got, want string) bool {
	if want == "" || want == "debug" {
		return true
	}
	rank := map[string]int{"debug": 0, "info": 1, "warn": 2, "error": 3}
	return rank[got] >= rank[want]
}
