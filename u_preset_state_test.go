package tls

import (
	"bytes"
	"slices"
	"testing"
	"time"
)

// Exercise the public build followed by Handshake, which rebuilds a custom
// hello. The peer verifies that the first build and the wire agree.
func handshakeWithPreset(t *testing.T, spec *ClientHelloSpec, clientConfig, serverConfig *Config) *UConn {
	t.Helper()
	raw, peer := localPipe(t)
	defer raw.Close()
	defer peer.Close()
	deadline := time.Now().Add(5 * time.Second)
	if err := raw.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	client := UClient(raw, clientConfig, HelloCustom)
	if err := client.ApplyPreset(spec); err != nil {
		t.Fatal(err)
	}
	if err := client.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	sessionID := bytes.Clone(client.HandshakeState.Hello.SessionId)
	server := Server(peer, serverConfig)
	done := make(chan error, 1)
	go func() { done <- server.Handshake() }()
	err := client.Handshake()
	if err != nil {
		raw.Close()
	}
	if peerErr := <-done; err != nil || peerErr != nil {
		t.Fatalf("client: %v, server: %v", err, peerErr)
	}
	state := client.ConnectionState()
	if len(state.VerifiedChains) == 0 || !state.HandshakeComplete || state.DidResume != server.ConnectionState().DidResume {
		t.Fatal("expected a verified handshake with matching resumption state")
	}
	if !bytes.Equal(client.HandshakeState.Hello.SessionId, sessionID) {
		t.Fatal("rebuilding the same ClientHello changed the session ID")
	}
	return client
}

func TestPresetCipherSuites(t *testing.T) {
	spec, err := UTLSIdToSpec(HelloChrome_133)
	if err != nil {
		t.Fatal(err)
	}
	spec.CipherSuites = nil
	for _, version := range []uint16{VersionTLS12, VersionTLS13} {
		t.Run(VersionName(version), func(t *testing.T) {
			server := testConfigServer.Clone()
			server.MinVersion, server.MaxVersion = version, version
			c := handshakeWithPreset(t, &spec, testConfigClient.Clone(), server)
			if c.ConnectionState().Version != version || len(c.HandshakeState.Hello.CipherSuites) == 0 {
				t.Fatal("default cipher suites did not negotiate the requested version")
			}
		})
	}
	// A non-nil slice is an explicit override, even if empty.
	spec.CipherSuites = []uint16{}
	client := UClient(nil, testConfigClient.Clone(), HelloCustom)
	if err := client.ApplyPreset(&spec); err != nil {
		t.Fatal(err)
	}
	if len(client.HandshakeState.Hello.CipherSuites) != 0 {
		t.Fatal("replaced explicitly empty suites with defaults")
	}
}

func TestPresetSignatureAlgorithmsCert(t *testing.T) {
	sig := &SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []SignatureScheme{ECDSAWithP256AndSHA256, PSSWithSHA256}}
	cert := &SignatureAlgorithmsCertExtension{SupportedSignatureAlgorithms: []SignatureScheme{PKCS1WithSHA256}}
	for _, extensions := range [][]TLSExtension{{sig, cert}, {cert, sig}} {
		c := UClient(nil, testConfigClient.Clone(), HelloCustom)
		spec := &ClientHelloSpec{Extensions: extensions, CipherSuites: []uint16{TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}}
		if err := c.ApplyPreset(spec); err != nil {
			t.Fatal(err)
		}
		if err := c.BuildHandshakeState(); err != nil {
			t.Fatal(err)
		}
		hello := c.HandshakeState.Hello
		for _, got := range []*PubClientHelloMsg{hello, UnmarshalClientHello(hello.Raw)} {
			if got == nil || !slices.Equal(got.SupportedSignatureAlgorithms, sig.SupportedSignatureAlgorithms) ||
				!slices.Equal(got.SupportedSignatureAlgorithmsCert, cert.SupportedSignatureAlgorithms) {
				t.Errorf("signature lists disagree with extensions starting with %T", extensions[0])
			}
		}
	}
}

func TestPresetGetSessionID(t *testing.T) {
	spec, err := UTLSIdToSpec(HelloChrome_133)
	if err != nil {
		t.Fatal(err)
	}
	client := testConfigClient.Clone()
	client.ClientSessionCache = NewLRUClientSessionCache(1)
	server := testConfigServer.Clone()
	server.MaxVersion = VersionTLS12
	calls := 0
	var wantTicket []byte
	wantID := [32]byte{1, 2, 3}
	spec.GetSessionID = func(ticket []byte) [32]byte {
		calls++
		if len(ticket) == 0 || !bytes.Equal(ticket, wantTicket) {
			t.Error("callback did not receive the cached TLS 1.2 ticket")
		}
		clear(ticket) // the callback must not modify the cache or the active ticket
		return wantID
	}
	first := handshakeWithPreset(t, &spec, client, server)
	if first.ConnectionState().DidResume || calls != 0 || len(first.HandshakeState.Hello.SessionId) != 32 {
		t.Fatal("expected a random ID and no callback on the first handshake")
	}
	cached, ok := client.ClientSessionCache.Get(client.ServerName)
	if !ok || len(cached.SessionTicket()) == 0 {
		t.Fatal("missing TLS 1.2 ticket")
	}
	wantTicket = bytes.Clone(cached.SessionTicket())
	second := handshakeWithPreset(t, &spec, client, server)
	hello := UnmarshalClientHello(second.HandshakeState.Hello.Raw)
	if !second.ConnectionState().DidResume || calls != 1 || hello == nil || !bytes.Equal(hello.SessionId, wantID[:]) ||
		!bytes.Equal(hello.SessionTicket, wantTicket) || !bytes.Equal(cached.SessionTicket(), wantTicket) {
		t.Fatalf("resumed = %v, GetSessionID calls = %d, expected one call and the original ticket", second.ConnectionState().DidResume, calls)
	}
}

func TestPresetSessionIDEntropy(t *testing.T) {
	// This minimal preset needs only the random, one session ID and the
	// extension seeds. QUIC omits the session ID entirely.
	for _, transport := range []string{"TCP", "QUIC"} {
		t.Run(transport, func(t *testing.T) {
			idSize := 32
			if transport == "QUIC" {
				idSize = 0
			}
			source := &incrementingSource{}
			cfg := testConfigClient.Clone()
			cfg.Rand = source
			var c *UConn
			if transport == "QUIC" {
				c = UQUICClient(&QUICConfig{TLSConfig: cfg}, HelloCustom).conn
			} else {
				c = UClient(nil, cfg, HelloCustom)
			}
			spec := &ClientHelloSpec{TLSVersMin: VersionTLS13, TLSVersMax: VersionTLS13}
			if err := c.ApplyPreset(spec); err != nil {
				t.Fatal(err)
			}
			if got := len(c.HandshakeState.Hello.SessionId); got != idSize {
				t.Fatalf("session ID length = %d, want %d", got, idSize)
			}
			if want := 32 + idSize + 2*ssl_grease_seed_count; int(source.next) != want {
				t.Fatalf("read %d random bytes, want %d", source.next, want)
			}
		})
	}
}

// Compare the built-in path and a freshly constructed custom preset with the
// same empty session cache. Both builds omit the empty PSK from the wire.
func BenchmarkUClientHelloWithCache(b *testing.B) {
	for _, id := range []ClientHelloID{HelloChrome_133, HelloChrome_155} {
		b.Run(id.Str(), func(b *testing.B) {
			cfg := testConfigClient.Clone()
			cfg.ClientSessionCache = NewLRUClientSessionCache(1)
			cfg.OmitEmptyPsk = true
			cfg.AlwaysIncludePSK = true
			b.Run("Builtin", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					c := UClient(nil, cfg, id)
					if err := c.BuildHandshakeState(); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("Custom", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					c := UClient(nil, cfg, HelloCustom)
					spec, err := UTLSIdToSpec(id)
					if err != nil {
						b.Fatal(err)
					}
					if err := c.ApplyPreset(&spec); err != nil {
						b.Fatal(err)
					}
					if err := c.BuildHandshakeState(); err != nil {
						b.Fatal(err)
					}
				}
			})
		})
	}
}
