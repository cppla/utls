package tls

import (
	"slices"
	"testing"
)

func TestClientHelloSpecCloneValueExtensionPrivateSlices(t *testing.T) {
	type valueExt struct {
		*GenericExtension
		data      []byte
		suites    []uint16
		protocols []string
	}
	ext := valueExt{
		GenericExtension: &GenericExtension{Id: 42},
		data:             []byte{1, 2, 3}[:2],
		suites:           []uint16{TLS_AES_128_GCM_SHA256},
		protocols:        []string{"h2"},
	}
	spec := &ClientHelloSpec{Extensions: []TLSExtension{ext, ext}}
	cloned := spec.clone()
	a, b := cloned.Extensions[0].(valueExt), cloned.Extensions[1].(valueExt)
	if !slices.Equal(a.data, ext.data) || cap(a.data) != cap(ext.data) ||
		!slices.Equal(a.suites, ext.suites) || !slices.Equal(a.protocols, ext.protocols) {
		t.Fatal("clone changed private slice contents or capacity")
	}
	a.data[0], a.suites[0], a.protocols[0] = 9, TLS_AES_256_GCM_SHA384, "http/1.1"
	if b.data[0] != 9 || b.suites[0] != TLS_AES_256_GCM_SHA384 || b.protocols[0] != "http/1.1" {
		t.Fatal("clone lost shared private slices")
	}
	if ext.data[0] != 1 || ext.suites[0] != TLS_AES_128_GCM_SHA256 || ext.protocols[0] != "h2" {
		t.Fatal("clone retained the caller's private slices")
	}
}
