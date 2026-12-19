package tls

import "testing"

func TestClientHelloSpecClonePrivateValueFields(t *testing.T) {
	type entry struct {
		label string
		fixed [2]byte
		data  []byte
	}
	type valueExt struct {
		*GenericExtension
		tag     string
		entries map[string]entry
		extra   any
	}
	item := entry{label: "original", fixed: [2]byte{2, 3}, data: []byte{4, 5}}
	ext := valueExt{GenericExtension: &GenericExtension{Id: 42, Data: item.data}, tag: "value", entries: map[string]entry{"item": item}, extra: item}
	spec := &ClientHelloSpec{Extensions: []TLSExtension{ext}}
	c := spec.clone().Extensions[0].(valueExt)
	got := c.entries["item"]
	if c.tag != ext.tag || got.label != item.label || got.fixed != item.fixed || len(got.data) != 2 || got.data[0] != 4 {
		t.Fatal("private value fields changed during cloning")
	}
	got.data[0] = 9
	if c.Data[0] != 9 || c.extra.(entry).data[0] != 9 {
		t.Fatal("clone lost an internal slice alias")
	}
	delete(c.entries, "item")
	if item.data[0] != 4 || len(ext.entries) != 1 || c.GenericExtension == ext.GenericExtension {
		t.Fatal("clone retained caller-owned state")
	}
}
