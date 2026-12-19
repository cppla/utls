package tls_test

import (
	"bytes"
	"errors"
	"testing"

	tls "github.com/refraction-networking/utls"
)

// A caller can embed GREASE ECH and customize its wire encoding.
type countingGREASEECH struct {
	*tls.GREASEEncryptedClientHelloExtension
	reads int
	err   error
}

func (e *countingGREASEECH) Read(p []byte) (int, error) {
	e.reads++
	if e.err != nil {
		return 0, e.err
	}
	return e.GREASEEncryptedClientHelloExtension.Read(p)
}

func TestGREASEECHApplyConfig(t *testing.T) {
	client := tls.UClient(nil, &tls.Config{ServerName: "example.test"}, tls.HelloCustom)
	if err := client.ApplyPreset(&tls.ClientHelloSpec{
		TLSVersMin: tls.VersionTLS12, TLSVersMax: tls.VersionTLS13,
		CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256},
		Extensions: []tls.TLSExtension{
			&tls.SupportedVersionsExtension{Versions: []uint16{tls.VersionTLS13}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	ech := &countingGREASEECH{GREASEEncryptedClientHelloExtension: tls.BoringGREASEECH()}
	client.Extensions = append(client.Extensions, ech)
	hello := client.HandshakeState.Hello
	for _, step := range []struct {
		name  string
		apply func() error
	}{
		{"direct", client.ApplyConfig},
		{"without session", client.BuildHandshakeStateWithoutSession},
		{"with session", client.BuildHandshakeState},
		{"direct after build", client.ApplyConfig},
	} {
		hello.Random[0]++
		ech.reads = 0
		if err := step.apply(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if ech.reads != 1 {
			t.Fatalf("%s: got %d ECH reads, want 1", step.name, ech.reads)
		}
		if decoded := tls.UnmarshalClientHello(hello.Raw); decoded == nil || !bytes.Equal(decoded.Random, hello.Random) {
			t.Fatalf("%s: missing or stale ClientHello", step.name)
		}
	}

	saved := bytes.Clone(hello.Raw)
	ech.err = errors.New("custom ECH read failed")
	if err := client.ApplyConfig(); !errors.Is(err, ech.err) {
		t.Fatalf("ApplyConfig returned %v, want %v", err, ech.err)
	}
	if !bytes.Equal(hello.Raw, saved) {
		t.Fatal("failed ApplyConfig replaced the last valid ClientHello")
	}

	// Removing GREASE ECH must also remove the implicit marshal.
	client.Extensions = client.Extensions[:len(client.Extensions)-1]
	hello.Random[0]++
	if err := client.ApplyConfig(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(hello.Raw, saved) {
		t.Fatal("ApplyConfig without GREASE ECH changed the wire bytes")
	}
}
