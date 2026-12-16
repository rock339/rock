//go:build linux

package datapath

import (
	"testing"
	"time"
)

func TestConnStateExpired(t *testing.T) {
	const now = uint64(1_000_000_000_000) // CLOCK_MONOTONIC: 1000s, not Unix time
	const ttl = uint64(5 * time.Minute)

	tests := []struct {
		name string
		last uint64
		want bool
	}{
		{name: "missing timestamp", last: 0, want: true},
		{name: "fresh", last: now - uint64(time.Second), want: false},
		{name: "exactly at ttl", last: now - ttl, want: false},
		{name: "past ttl", last: now - ttl - 1, want: true},
		{name: "updated after sample", last: now + 1, want: false},
		{name: "no overflow near max", last: ^uint64(0) - 10, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := connStateExpired(tc.last, now, ttl); got != tc.want {
				t.Fatalf("connStateExpired(%d, %d, %d) = %v, want %v",
					tc.last, now, ttl, got, tc.want)
			}
		})
	}
}

func TestMonotonicNSAdvances(t *testing.T) {
	before, err := monotonicNS()
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	after, err := monotonicNS()
	if err != nil {
		t.Fatal(err)
	}
	if after <= before {
		t.Fatalf("monotonic clock did not advance: before=%d after=%d", before, after)
	}
	// CLOCK_MONOTONIC counts since boot, while UnixNano counts since 1970.
	// If this ever fails, the sweeper is likely using the wrong clock again.
	if wall := uint64(time.Now().UnixNano()); after >= wall {
		t.Fatalf("monotonicNS=%d looks like wall-clock time (UnixNano=%d)", after, wall)
	}
}
