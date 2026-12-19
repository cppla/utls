package tls

import (
	"bytes"
	"errors"
	"testing"
)

func TestGREASEECHSingleMarshalPerBuild(t *testing.T) {
	preset, err := UTLSIdToSpec(HelloChrome_133)
	if err != nil {
		t.Fatal(err)
	}
	// The padding callback runs once per encoding, even when it omits padding.
	calls := 0
	preset.Extensions = append(preset.Extensions, &UtlsPaddingExtension{
		GetPaddingLen: func(int) (int, bool) {
			calls++
			return 0, false
		},
	})
	client := UClient(nil, testConfigClient.Clone(), HelloCustom)
	if err := client.ApplyPreset(&preset); err != nil {
		t.Fatal(err)
	}

	var first []byte
	for build := 1; build <= 2; build++ {
		if err := client.BuildHandshakeState(); err != nil {
			t.Fatal(err)
		}
		if calls != build {
			t.Fatalf("after %d builds, got %d encodings", build, calls)
		}
		raw := client.HandshakeState.Hello.Raw
		hello := UnmarshalClientHello(raw)
		if hello == nil || len(hello.encryptedClientHello) == 0 || client.ech == nil {
			t.Fatal("missing GREASE ECH extension")
		}
		if build == 1 {
			first = bytes.Clone(raw)
		} else if !bytes.Equal(first, raw) {
			t.Fatal("rebuilding an unchanged ClientHello changed the wire bytes")
		}
	}
}

func TestGREASEECHSessionCache(t *testing.T) {
	clientConfig := testConfigClient.Clone()
	clientConfig.ClientSessionCache = NewLRUClientSessionCache(1)
	clientConfig.AlwaysIncludePSK = true
	serverConfig := testConfigServer.Clone()
	serverConfig.MinVersion = VersionTLS13
	serverConfig.NextProtos = []string{"h2"}

	// A strict preset still reports an empty PSK when the cache is cold.
	client := UClient(nil, clientConfig.Clone(), HelloChrome_133)
	if err := client.BuildHandshakeState(); !errors.Is(err, ErrEmptyPsk) {
		t.Fatalf("empty cache: got %v, want ErrEmptyPsk", err)
	}

	preset, err := UTLSIdToSpec(HelloChrome_133)
	if err != nil {
		t.Fatal(err)
	}
	for _, resume := range []bool{false, true} {
		cfg := clientConfig.Clone()
		// Only the first handshake is allowed to omit the PSK. The handshake
		// helper reads application data so the ticket reaches the shared cache.
		cfg.OmitEmptyPsk = !resume
		serverState, clientState, err := testUtlsHandshake(t, cfg, serverConfig, &preset)
		if err != nil {
			t.Fatalf("resume=%v: %v", resume, err)
		}
		for _, state := range []ConnectionState{serverState, clientState} {
			if state.Version != VersionTLS13 || state.DidResume != resume || state.NegotiatedProtocol != "h2" {
				t.Fatalf("resume=%v: version=%#x DidResume=%v ALPN=%q", resume, state.Version, state.DidResume, state.NegotiatedProtocol)
			}
		}
	}

	// The built-in preset takes a different ownership path from ApplyPreset.
	client = UClient(nil, clientConfig.Clone(), HelloChrome_133)
	if err := client.BuildHandshakeState(); err != nil {
		t.Fatalf("warm cache: %v", err)
	}
	hello := UnmarshalClientHello(client.HandshakeState.Hello.Raw)
	if hello == nil || len(hello.PskIdentities) != 1 || len(hello.encryptedClientHello) == 0 {
		t.Fatal("expected both GREASE ECH and the cached PSK")
	}
}

func BenchmarkGREASEECHRebuild(b *testing.B) {
	for _, id := range []ClientHelloID{HelloChrome_133, HelloChrome_155, HelloFirefox_148} {
		b.Run(id.Str(), func(b *testing.B) {
			client := UClient(nil, testConfigClient.Clone(), id)
			if err := client.BuildHandshakeState(); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(client.HandshakeState.Hello.Raw)))
			for b.Loop() {
				if err := client.BuildHandshakeState(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
