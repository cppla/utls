package tls

import (
	"fmt"
	"slices"
	"sync"
	"testing"
)

func TestUClientSharedConfigSetters(t *testing.T) {
	cache := NewLRUClientSessionCache(1)
	cfg := &Config{ServerName: "base.example", ClientSessionCache: cache}
	a := UClient(nil, cfg, HelloChrome_133)
	b := UClient(nil, cfg, HelloChrome_133)
	a.SetSNI("first.example")
	private := NewLRUClientSessionCache(1)
	a.SetSessionCache(private)
	if err := b.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	if got := b.HandshakeState.Hello.ServerName; got != "base.example" {
		t.Errorf("second client used SNI %q", got)
	}
	if err := a.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	if got := a.HandshakeState.Hello.ServerName; got != "first.example" {
		t.Errorf("first client used SNI %q", got)
	}
	if cfg.ServerName != "base.example" || cfg.ClientSessionCache != cache {
		t.Error("client setters modified the shared Config")
	}
	if b.config.ClientSessionCache != cache || a.config.ClientSessionCache != private {
		t.Error("session cache override was not isolated")
	}
}

func TestUClientSharedConfigConcurrentBuild(t *testing.T) {
	cfg := &Config{ServerName: "client-00.example", NextProtos: []string{"one", "two"}}
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			name := fmt.Sprintf("client-%02d.example", i+1)
			c := UClient(nil, cfg, HelloChrome_133)
			c.SetSNI(name)
			if i%2 == 0 {
				if err := c.BuildHandshakeStateWithoutSession(); err != nil {
					t.Error(err)
					return
				}
			}
			if err := c.BuildHandshakeState(); err != nil {
				t.Error(err)
				return
			}
			if got := c.HandshakeState.Hello.ServerName; got != name {
				t.Errorf("SNI = %q, want %q", got, name)
			}
			if got := c.HandshakeState.Hello.AlpnProtocols; !slices.Equal(got, []string{"h2", "http/1.1"}) {
				t.Errorf("unexpected ALPN %q", got)
			}
		})
	}
	wg.Wait()
	if cfg.ServerName != "client-00.example" || !slices.Equal(cfg.NextProtos, []string{"one", "two"}) ||
		cfg.MinVersion != 0 || cfg.MaxVersion != 0 || cfg.CurvePreferences != nil || cfg.Renegotiation != RenegotiateNever {
		t.Error("building client hellos modified the shared Config")
	}
}

func TestUClientSharedConfigALPN(t *testing.T) {
	cfg := &Config{ServerName: "base.example", NextProtos: []string{"h2"}}
	a := UClient(nil, cfg, HelloGolang)
	b := UClient(nil, cfg, HelloGolang)
	for _, c := range []*UConn{a, b} {
		if err := c.BuildHandshakeState(); err != nil {
			t.Fatal(err)
		}
		if got := c.HandshakeState.Hello.AlpnProtocols; !slices.Equal(got, []string{"h2"}) {
			t.Fatalf("unexpected ALPN %q", got)
		}
	}
	a.HandshakeState.Hello.AlpnProtocols[0] = "changed"
	if cfg.NextProtos[0] != "h2" || b.HandshakeState.Hello.AlpnProtocols[0] != "h2" {
		t.Error("client hello retained caller-owned ALPN slice")
	}
}

func TestUQUICSharedConfigPreset(t *testing.T) {
	cfg := &Config{ServerName: "base.example", MinVersion: VersionTLS13, NextProtos: []string{"h3", "h3-29"}, SessionTicketsDisabled: true}
	qcfg := &QUICConfig{TLSConfig: cfg}
	a := UQUICClient(qcfg, HelloCustom)
	b := UQUICClient(qcfg, HelloCustom)
	a.SetTransportParameters(nil)
	if err := a.ApplyPreset(uQUICParametersSpec(&QUICTransportParametersExtension{})); err != nil {
		t.Fatal(err)
	}
	if err := a.conn.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	if got := a.conn.HandshakeState.Hello.AlpnProtocols; !slices.Equal(got, []string{"h3"}) {
		t.Fatalf("unexpected ALPN %q", got)
	}
	for _, other := range []*Config{cfg, b.conn.config} {
		if other.MaxVersion != 0 || other.CurvePreferences != nil || !slices.Equal(other.NextProtos, []string{"h3", "h3-29"}) {
			t.Fatal("QUIC preset modified another client's configuration")
		}
	}
}
