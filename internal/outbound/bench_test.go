package outbound

import (
	"context"
	"testing"
)

func BenchmarkDirectUDPRoundTrip(b *testing.B) {
	target, closeEcho := echoUDP(b)
	defer closeEcho()
	d := NewDirect(0)
	pc, err := d.NewPacketConn(context.Background())
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	payload := []byte("0123456789abcdef0123456789abcdef")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := pc.WriteTo(payload, target); err != nil {
			b.Fatal(err)
		}
		if _, _, err := pc.ReadFrom(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSOCKS5UDPRoundTrip(b *testing.B) {
	target, closeEcho := echoUDP(b)
	defer closeEcho()
	addr, closeSrv := startSocks5(b, "", "")
	defer closeSrv()
	d, err := FromURL("socks5://"+addr, Options{})
	if err != nil {
		b.Fatal(err)
	}
	pc, err := d.NewPacketConn(context.Background())
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	payload := []byte("0123456789abcdef0123456789abcdef")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := pc.WriteTo(payload, target); err != nil {
			b.Fatal(err)
		}
		if _, _, err := pc.ReadFrom(); err != nil {
			b.Fatal(err)
		}
	}
}
