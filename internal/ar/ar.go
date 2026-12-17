// Copyright 2026 Alex Stockwell and pkgmirror contributors.
// SPDX-License-Identifier: MIT

// Package ar reads and writes the common Unix ar archive format used
// by Debian .deb packages (see deb(5)): an 8-byte global header
// "!<arch>\n" followed by members, each with a 60-byte ASCII header
// and a body padded to an even length.
//
// It replaces github.com/blakesmith/ar, whose reader panics on a
// member header with a negative size (GO-2026-6905, no upstream fix).
// pkgmirror parses .deb files uploaded by users and fetched from
// upstreams, so every header field is validated before use. Only the
// API subset pkgmirror uses is provided; it mirrors blakesmith/ar's
// names so call sites only change their import.
package ar

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

const (
	globalHeader = "!<arch>\n"
	headerLen    = 60
	fileMagic    = "`\n"
)

// ErrHeader is returned (wrapped) for a malformed archive or member header.
var ErrHeader = errors.New("ar: invalid header")

// Header describes one archive member.
type Header struct {
	Name    string
	ModTime time.Time
	Uid     int
	Gid     int
	Mode    int64
	Size    int64
}

// Reader reads members sequentially. Call Next to advance to a
// member, then Read to read its body.
type Reader struct {
	r         io.Reader
	started   bool
	remaining int64 // body bytes left in the current member
	pad       int64 // padding byte after the current member's body
}

// NewReader returns a Reader for the archive in r.
func NewReader(r io.Reader) *Reader { return &Reader{r: r} }

// Next skips the rest of the current member and returns the next
// member's header. It returns io.EOF at the end of the archive.
func (rd *Reader) Next() (*Header, error) {
	if !rd.started {
		rd.started = true
		var magic [len(globalHeader)]byte
		if _, err := io.ReadFull(rd.r, magic[:]); err != nil {
			return nil, fmt.Errorf("%w: global header: %v", ErrHeader, err)
		}
		if string(magic[:]) != globalHeader {
			return nil, fmt.Errorf("%w: bad global header", ErrHeader)
		}
	}
	if _, err := io.CopyN(io.Discard, rd.r, rd.remaining+rd.pad); err != nil {
		return nil, unexpected(err)
	}
	rd.remaining, rd.pad = 0, 0

	var buf [headerLen]byte
	n, err := io.ReadFull(rd.r, buf[:])
	if err == io.EOF && n == 0 {
		return nil, io.EOF
	}
	if err != nil {
		return nil, fmt.Errorf("%w: member header: %v", ErrHeader, unexpected(err))
	}
	h, err := parseHeader(buf[:])
	if err != nil {
		return nil, err
	}
	rd.remaining, rd.pad = h.Size, h.Size%2
	return h, nil
}

// Read reads from the current member's body.
func (rd *Reader) Read(p []byte) (int, error) {
	if rd.remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > rd.remaining {
		p = p[:rd.remaining]
	}
	n, err := rd.r.Read(p)
	rd.remaining -= int64(n)
	if err == io.EOF && rd.remaining > 0 {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func parseHeader(b []byte) (*Header, error) {
	if string(b[58:60]) != fileMagic {
		return nil, fmt.Errorf("%w: bad member magic", ErrHeader)
	}
	field := func(lo, hi int) string { return strings.TrimRight(string(b[lo:hi]), " ") }
	num := func(name, s string, base int) (int64, error) {
		if s == "" {
			return 0, nil
		}
		v, err := strconv.ParseInt(s, base, 64)
		if err != nil || v < 0 {
			return 0, fmt.Errorf("%w: %s %q", ErrHeader, name, s)
		}
		return v, nil
	}
	mtime, err := num("mtime", field(16, 28), 10)
	if err != nil {
		return nil, err
	}
	uid, err := num("uid", field(28, 34), 10)
	if err != nil {
		return nil, err
	}
	gid, err := num("gid", field(34, 40), 10)
	if err != nil {
		return nil, err
	}
	mode, err := num("mode", field(40, 48), 8)
	if err != nil {
		return nil, err
	}
	sizeStr := field(48, 58)
	if sizeStr == "" {
		return nil, fmt.Errorf("%w: empty size", ErrHeader)
	}
	size, err := num("size", sizeStr, 10)
	if err != nil {
		return nil, err
	}
	return &Header{
		Name:    field(0, 16),
		ModTime: time.Unix(mtime, 0),
		Uid:     int(uid),
		Gid:     int(gid),
		Mode:    mode,
		Size:    size,
	}, nil
}

func unexpected(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

// Writer writes an archive. Call WriteGlobalHeader once, then
// WriteHeader + Write for each member.
type Writer struct {
	w       io.Writer
	pending int64 // body bytes still expected for the current member
	pad     bool
}

// NewWriter returns a Writer that writes to w.
func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }

// WriteGlobalHeader writes the "!<arch>\n" archive header.
func (aw *Writer) WriteGlobalHeader() error {
	_, err := io.WriteString(aw.w, globalHeader)
	return err
}

// WriteHeader finishes the previous member and writes h. The caller
// then writes exactly h.Size bytes with Write.
func (aw *Writer) WriteHeader(h *Header) error {
	if err := aw.finish(); err != nil {
		return err
	}
	if len(h.Name) > 16 || h.Size < 0 {
		return fmt.Errorf("%w: name %q / size %d", ErrHeader, h.Name, h.Size)
	}
	var mtime int64
	if !h.ModTime.IsZero() {
		mtime = h.ModTime.Unix()
	}
	hdr := fmt.Sprintf("%-16s%-12d%-6d%-6d%-8o%-10d%s", h.Name, mtime, h.Uid, h.Gid, h.Mode, h.Size, fileMagic)
	if len(hdr) != headerLen {
		return fmt.Errorf("%w: field overflow", ErrHeader)
	}
	if _, err := io.WriteString(aw.w, hdr); err != nil {
		return err
	}
	aw.pending, aw.pad = h.Size, h.Size%2 == 1
	return nil
}

// Write writes body bytes for the current member.
func (aw *Writer) Write(p []byte) (int, error) {
	if int64(len(p)) > aw.pending {
		return 0, errors.New("ar: write exceeds header size")
	}
	n, err := aw.w.Write(p)
	aw.pending -= int64(n)
	if err == nil && aw.pending == 0 {
		err = aw.finish()
	}
	return n, err
}

func (aw *Writer) finish() error {
	if aw.pending > 0 {
		return errors.New("ar: member body shorter than header size")
	}
	if aw.pad {
		aw.pad = false
		_, err := aw.w.Write([]byte{'\n'})
		return err
	}
	return nil
}
