// Copyright 2026 Alex Stockwell and pkgmirror contributors.
// SPDX-License-Identifier: MIT

package ar

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func build(t *testing.T, members map[string]string, order []string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := NewWriter(&buf)
	if err := w.WriteGlobalHeader(); err != nil {
		t.Fatal(err)
	}
	for _, name := range order {
		body := members[name]
		if err := w.WriteHeader(&Header{Name: name, Mode: 0o644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func TestRoundTrip(t *testing.T) {
	order := []string{"debian-binary", "control.tar.gz", "data.tar.xz", "empty"}
	members := map[string]string{
		"debian-binary":  "2.0\n",
		"control.tar.gz": "odd-length", // 10 bytes: no pad
		"data.tar.xz":    "odd",        // 3 bytes: padded
		"empty":          "",
	}
	r := NewReader(bytes.NewReader(build(t, members, order)))
	for _, want := range order {
		h, err := r.Next()
		if err != nil {
			t.Fatalf("Next (%s): %v", want, err)
		}
		if h.Name != want || h.Mode != 0o644 || h.Size != int64(len(members[want])) {
			t.Fatalf("header = %+v, want name %q", h, want)
		}
		got, err := io.ReadAll(r)
		if err != nil || string(got) != members[want] {
			t.Fatalf("body %q err %v, want %q", got, err, members[want])
		}
	}
	if _, err := r.Next(); err != io.EOF {
		t.Fatalf("final Next = %v, want io.EOF", err)
	}
}

func TestNextSkipsUnreadBodies(t *testing.T) {
	r := NewReader(bytes.NewReader(build(t, map[string]string{"a": "xyz", "b": "hello"}, []string{"a", "b"})))
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	h, err := r.Next() // without reading "a"
	if err != nil || h.Name != "b" {
		t.Fatalf("Next = %+v, %v", h, err)
	}
	if got, _ := io.ReadAll(r); string(got) != "hello" {
		t.Fatalf("body = %q", got)
	}
}

// GO-2026-6905: blakesmith/ar panics on a negative member size.
func TestRejectsMalformedHeaders(t *testing.T) {
	hdr := func(size string) string {
		h := []byte(strings.Repeat(" ", headerLen))
		copy(h[0:], "evil")
		copy(h[48:], size)
		copy(h[58:], fileMagic)
		return globalHeader + string(h)
	}
	cases := map[string]string{
		"negative size":  hdr("-100"),
		"non-numeric":    hdr("12ab"),
		"empty size":     hdr(""),
		"bad magic":      globalHeader + strings.Repeat(" ", headerLen),
		"bad global":     "!<arcx>\n",
		"truncated":      globalHeader + "short",
		"truncated body": hdr("100"),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			r := NewReader(strings.NewReader(in))
			h, err := r.Next()
			if err == nil {
				// Only "truncated body" gets past Next; reading must fail cleanly.
				_, err = io.ReadAll(r)
				if !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("header %+v accepted and read err = %v", h, err)
				}
				return
			}
			if !errors.Is(err, ErrHeader) {
				t.Fatalf("err = %v, want ErrHeader", err)
			}
		})
	}
}

func TestWriterRejectsShortBody(t *testing.T) {
	w := NewWriter(io.Discard)
	_ = w.WriteGlobalHeader()
	_ = w.WriteHeader(&Header{Name: "a", Size: 5})
	_, _ = w.Write([]byte("ab"))
	if err := w.WriteHeader(&Header{Name: "b"}); err == nil {
		t.Fatal("expected error for short body")
	}
}
