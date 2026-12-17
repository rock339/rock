//go:build linux

package proxy

import (
	"net"
	"testing"
)

func BenchmarkTProxyUDPReadPacket(b *testing.B) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	src, err := NewTProxyUDPSource(srv)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = src.Close() }()
	cli, err := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = cli.Close() }()
	payload := []byte("benchmark-udp-payload")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := cli.Write(payload); err != nil {
			b.Fatal(err)
		}
		if _, _, _, err := src.ReadPacket(); err != nil {
			b.Fatal(err)
		}
	}
}
