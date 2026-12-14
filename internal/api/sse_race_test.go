package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/rockproxy/rock/internal/dns"
)

// TestBusPublishCancelRace hammers Publish while subscribers cancel. Before
// the subscriber mutex existed this panicked with "send on closed channel".
func TestBusPublishCancelRace(t *testing.T) {
	bus := NewBus()
	var wg sync.WaitGroup
	stop := make(chan struct{})

	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					bus.Publish("test", i)
				}
			}
		}()
	}
	for i := 0; i < 64; i++ {
		ch, cancel := bus.Subscribe()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case _, ok := <-ch:
					if !ok {
						return
					}
				case <-stop:
					return
				}
			}
		}()
		cancel()
	}
	close(stop)
	wg.Wait()
}

func TestLogHubAndDNSLogConcurrentCancel(t *testing.T) {
	hub := NewLogHub(8)
	dl := NewDNSLog(8)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 200; n++ {
				hub.Add("info", "line")
				dl.Add(dns.QueryEvent{Name: "a.test"})
			}
		}()
	}
	for i := 0; i < 32; i++ {
		_, ch, cancel := hub.Subscribe()
		dch, dcancel := dl.Subscribe()
		go func() {
			for range ch {
			}
		}()
		go func() {
			for range dch {
			}
		}()
		cancel()
		dcancel()
	}
	wg.Wait()
}

// TestSSECloseDuringStream closes the subscriber while the handler is writing,
// which used to leave a publisher sending into a closed channel.
func TestSSECloseDuringStream(t *testing.T) {
	bus := NewBus()
	s := &Server{opts: Options{Version: "test", Started: time.Now()}, events: bus, logs: NewLogHub(8), dnslog: NewDNSLog(8)}
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodGet, "/api/v1/events", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.handleEvents(rec, req)
	}()
	for i := 0; i < 50; i++ {
		bus.Publish("tick", i)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("SSE handler did not return after cancel")
	}
	bus.Publish("after", 1)
}
