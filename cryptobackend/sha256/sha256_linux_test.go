// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build goexperiment.systemcrypto

package sha256

import (
	"bytes"
	"testing"
)

func TestOpenSSLMarshal(t *testing.T) {
	h := newHash(hashSHA256)
	prefix := bytes.Repeat([]byte("a"), h.BlockSize()+1)
	suffix := []byte("tail")
	h.Write(prefix)
	if h.backend == nil {
		t.Fatal("SHA-256 did not select OpenSSL")
	}

	state, err := h.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	restored := newHash(hashSHA256)
	if err := restored.UnmarshalBinary(state); err != nil {
		t.Fatalf("UnmarshalBinary: %v", err)
	}
	restored.Write(suffix)

	want := Sum256(append(prefix, suffix...))
	if got := restored.Sum(nil); !bytes.Equal(got, want[:]) {
		t.Fatalf("restored SHA-256 digest = %x, want %x", got, want)
	}
}
