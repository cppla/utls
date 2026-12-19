package tls

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
)

type linkedPresetExtension struct {
	GenericExtension
	Link        *linkedPresetExtension
	Short, Long []any
}

func TestClientHelloSpecCloneRecursiveViews(t *testing.T) {
	shared := &linkedPresetExtension{}
	shared.Link = shared
	items := []any{shared, (*GenericExtension)(nil), []byte{3, 4}}
	shared.Short, shared.Long = items[:1:1], items
	spec := &ClientHelloSpec{Extensions: []TLSExtension{shared, shared}}
	cloned := spec.clone()
	x := cloned.Extensions[0].(*linkedPresetExtension)
	if x == shared || x.Link != x || cloned.Extensions[1] != x {
		t.Fatal("clone lost a cycle or shared the caller's extension")
	}
	if len(x.Short) != 1 || cap(x.Short) != 1 || len(x.Long) != 3 || x.Short[0] != x || x.Long[0] != x {
		t.Fatal("recursive slice views were conflated")
	}
	if p, ok := x.Long[1].(*GenericExtension); !ok || p != nil {
		t.Fatal("typed nil was not preserved")
	}
	x.Long[2].([]byte)[0] = 9
	if items[2].([]byte)[0] != 3 {
		t.Fatal("nested interface retained the original payload")
	}
}

func TestChromeShuffleKeepsFixedExtensions(t *testing.T) {
	grease, pad, psk := &UtlsGREASEExtension{}, &UtlsPaddingExtension{}, &UtlsPreSharedKeyExtension{}
	a, b, c := &SNIExtension{}, &ALPNExtension{}, &SupportedCurvesExtension{}
	for range 64 {
		got := ShuffleChromeTLSExtensions([]TLSExtension{grease, a, b, c, pad, psk})
		if got[0] != grease || got[4] != pad || got[5] != psk {
			t.Fatal("moved a fixed extension")
		}
		for _, ext := range []TLSExtension{a, b, c} {
			if !slices.Contains(got[1:4], ext) {
				t.Fatal("dropped or duplicated an extension")
			}
		}
	}
}

func TestClientHelloSpecCloneRepeatedSlice(t *testing.T) {
	protocols := []string{"h2", "http/1.1"}
	spec := &ClientHelloSpec{Extensions: []TLSExtension{
		&ALPNExtension{AlpnProtocols: protocols},
		&ApplicationSettingsExtension{SupportedProtocols: protocols},
	}}
	c := spec.clone()
	c.Extensions[0].(*ALPNExtension).AlpnProtocols[0] = "clone"
	if c.Extensions[1].(*ApplicationSettingsExtension).SupportedProtocols[0] != "clone" || protocols[0] != "h2" {
		t.Fatal("an identical slice view should be shared only inside the clone")
	}
}

func TestApplyPresetProtocolSliceViews(t *testing.T) {
	// Both extensions can refer to different prefixes of the same list.
	for _, name := range []string{"short-first", "long-first"} {
		t.Run(name, func(t *testing.T) {
			protocols := []string{"h2", "http/1.1"}
			spec := &ClientHelloSpec{
				TLSVersMin: VersionTLS12, TLSVersMax: VersionTLS12,
				CipherSuites: []uint16{TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
				Extensions: []TLSExtension{
					&ApplicationSettingsExtensionNew{SupportedProtocols: protocols[:1:1]},
					&ALPNExtension{AlpnProtocols: protocols},
				},
			}
			if name == "long-first" {
				slices.Reverse(spec.Extensions)
			}
			c := UClient(nil, testConfigClient.Clone(), HelloCustom)
			if err := c.ApplyPreset(spec); err != nil {
				t.Fatal(err)
			}
			for _, ext := range c.Extensions {
				switch e := ext.(type) {
				case *ALPNExtension:
					if !slices.Equal(e.AlpnProtocols, protocols) {
						t.Fatalf("ALPN protocols = %q, want %q", e.AlpnProtocols, protocols)
					}
					e.AlpnProtocols[0] = "changed"
				case *ApplicationSettingsExtensionNew:
					if !slices.Equal(e.SupportedProtocols, protocols[:1]) || cap(e.SupportedProtocols) != 1 {
						t.Fatalf("application settings protocols = %q (cap %d), want [h2] (cap 1)", e.SupportedProtocols, cap(e.SupportedProtocols))
					}
				}
			}
			if protocols[0] != "h2" {
				t.Fatal("ApplyPreset retained a caller-owned slice")
			}
		})
	}
}

type chunkedHelloExtension struct {
	GenericExtension
	data []byte
	err  error
}

func (e *chunkedHelloExtension) Read(p []byte) (int, error) {
	if len(e.data) == 0 {
		return 0, e.err
	}
	n := copy(p, e.data[:1])
	e.data = e.data[n:]
	return n, nil
}

func TestMarshalClientHelloExtensionReads(t *testing.T) {
	c := UClient(nil, testConfigClient.Clone(), HelloChrome_133)
	if err := c.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	original := c.HandshakeState.Hello.Raw
	saved := bytes.Clone(original)
	ext := &chunkedHelloExtension{data: []byte{0x12, 0x34, 0, 0}, err: io.EOF}
	c.Extensions = []TLSExtension{ext}
	if err := c.MarshalClientHelloNoECH(); err != nil {
		t.Fatal(err)
	}
	raw := c.HandshakeState.Hello.Raw
	if !bytes.HasSuffix(raw, []byte{0, 4, 0x12, 0x34, 0, 0}) || !bytes.Equal(original, saved) {
		t.Fatal("bad extension bytes or previous hello modified")
	}
	ext.err = errors.New("extension read failed")
	if err := c.MarshalClientHelloNoECH(); !errors.Is(err, ext.err) {
		t.Fatalf("expected the extension error, got %v", err)
	}
	ext.err = io.EOF
	if err := c.MarshalClientHelloNoECH(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short extension: %v", err)
	}
	ext.data = []byte{0x12, 0x34, 0, 0, 1}
	if err := c.MarshalClientHelloNoECH(); err == nil {
		t.Fatal("accepted an extension longer than its declared length")
	}
	ext.err = nil
	if err := c.MarshalClientHelloNoECH(); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("stalled extension: %v", err)
	}
	if !bytes.Equal(c.HandshakeState.Hello.Raw, raw) {
		t.Fatal("failed marshal replaced the last successful hello")
	}
}

func TestMarshalClientHelloLengthChecks(t *testing.T) {
	c := UClient(nil, testConfigClient.Clone(), HelloChrome_133)
	if err := c.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	hello := c.HandshakeState.Hello
	saved := bytes.Clone(hello.Raw)
	for _, test := range []struct {
		name   string
		change func(*PubClientHelloMsg)
	}{
		{"random", func(h *PubClientHelloMsg) { h.Random = h.Random[:31] }},
		{"session", func(h *PubClientHelloMsg) { h.SessionId = make([]byte, 256) }},
		{"suites", func(h *PubClientHelloMsg) { h.CipherSuites = make([]uint16, 32768) }},
		{"compression", func(h *PubClientHelloMsg) { h.CompressionMethods = make([]byte, 256) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := *hello
			c.HandshakeState.Hello = &h
			test.change(&h)
			if err := c.MarshalClientHelloNoECH(); err == nil || !bytes.Equal(saved, h.Raw) {
				t.Fatal("invalid field accepted or previous hello modified")
			}
		})
	}
	c.HandshakeState.Hello = hello
	c.Extensions = []TLSExtension{&GenericExtension{Data: make([]byte, 65532)}}
	if err := c.MarshalClientHelloNoECH(); err == nil || !bytes.Equal(saved, hello.Raw) {
		t.Fatal("accepted oversized extension block or modified previous hello")
	}
	c.Extensions = []TLSExtension{&UtlsPaddingExtension{GetPaddingLen: func(int) (int, bool) { return -1, true }}}
	if err := c.MarshalClientHelloNoECH(); err == nil || !bytes.Equal(saved, hello.Raw) {
		t.Fatal("accepted negative padding or modified previous hello")
	}
}

func TestClientHelloConcurrentPresetOwnership(t *testing.T) {
	spec, err := UTLSIdToSpec(HelloChrome_133)
	if err != nil {
		t.Fatal(err)
	}
	// Include the two-step build and the public API for reusable presets.
	// Each connection must have its own mutable extensions and raw bytes.
	var wg sync.WaitGroup
	for i := range 24 {
		wg.Go(func() {
			cfg := testConfigClient.Clone()
			cfg.ServerName = fmt.Sprintf("client-%d.example", i)
			id := HelloChrome_133
			if i%3 == 0 {
				id = HelloCustom
			}
			c := UClient(nil, cfg, id)
			if id == HelloCustom {
				if err := c.ApplyPreset(&spec); err != nil {
					t.Error(err)
					return
				}
			} else if i%3 == 1 {
				if err := c.BuildHandshakeStateWithoutSession(); err != nil {
					t.Error(err)
					return
				}
			}
			if err := c.BuildHandshakeState(); err != nil {
				t.Error(err)
				return
			}
			raw := c.HandshakeState.Hello.Raw
			stored := bytes.Clone(raw)
			if !bytes.Contains(raw, []byte(cfg.ServerName)) {
				t.Errorf("missing server name for client %d", i)
			}
			changed := false
			for _, ext := range c.Extensions {
				if alpn, ok := ext.(*ALPNExtension); ok {
					if len(alpn.AlpnProtocols) == 0 || alpn.AlpnProtocols[0] != "h2" {
						t.Errorf("unexpected ALPN on client %d", i)
						return
					}
					alpn.AlpnProtocols[0] = "test-protocol"
					changed = true
				}
			}
			if !changed {
				t.Error("missing ALPN")
				return
			}
			if err := c.BuildHandshakeState(); err != nil {
				t.Error(err)
				return
			}
			if !bytes.Equal(raw, stored) || !bytes.Contains(c.HandshakeState.Hello.Raw, []byte("test-protocol")) {
				t.Errorf("rebuilt hello unexpectedly shared state on client %d", i)
			}
		})
	}
	wg.Wait()
	for _, ext := range spec.Extensions {
		if alpn, ok := ext.(*ALPNExtension); ok && alpn.AlpnProtocols[0] != "h2" {
			t.Fatal("mutated the shared preset")
		}
	}
}

// BenchmarkUClientHello separates the cost of encoding a prepared hello from
// building fresh per-connection state and completing a verified TLS handshake.
func BenchmarkUClientHello(b *testing.B) {
	clientConfig := testConfigClient.Clone()
	clientConfig.NextProtos = []string{"h2"}
	serverConfig := testConfigServer.Clone()
	serverConfig.NextProtos = []string{"h2"}
	serverConfig.SessionTicketsDisabled = true
	b.Run("Marshal", func(b *testing.B) {
		c := UClient(nil, clientConfig.Clone(), HelloChrome_133)
		if err := c.BuildHandshakeState(); err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		for b.Loop() {
			if err := c.MarshalClientHello(); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Build", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			c := UClient(nil, clientConfig.Clone(), HelloChrome_133)
			if err := c.BuildHandshakeState(); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Custom", func(b *testing.B) {
		spec, err := UTLSIdToSpec(HelloChrome_133)
		if err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		for b.Loop() {
			c := UClient(nil, clientConfig.Clone(), HelloCustom)
			if err := c.ApplyPreset(&spec); err != nil {
				b.Fatal(err)
			}
			if err := c.BuildHandshakeState(); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Handshake", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			clientConn, serverConn := net.Pipe()
			done := make(chan error, 1)
			go func() {
				done <- Server(serverConn, serverConfig).Handshake()
				serverConn.Close()
			}()
			client := UClient(clientConn, clientConfig.Clone(), HelloChrome_133)
			err := client.Handshake()
			clientConn.Close()
			serverErr := <-done
			if err != nil || serverErr != nil {
				b.Fatalf("handshake failed: client %v, server %v", err, serverErr)
			}
			if s := client.ConnectionState(); s.NegotiatedProtocol != "h2" || len(s.VerifiedChains) == 0 {
				b.Fatal("expected a verified h2 connection")
			}
		}
	})
}
