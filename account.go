// Copyright (c) 2026, the go-fileshare/localshare authors. All rights reserved.
// Use of this source code is governed by a BSD-3-Clause license that can be
// found in the LICENSE file.

package localshare

import (
	"context"
	"net/url"
	"unsafe"

	"github.com/go-fileshare/automount"
	"golang.org/x/crypto/md4"
)

// ntHash is the NT hash of an ASCII password: MD4 of its UTF-16LE form, which
// for ASCII is each byte followed by a zero. It is what NTLMv2 needs of the
// server, so the SMB server is given this and never the password. The
// intermediate buffer is wiped; the hash itself is the credential, and the
// caller wipes it.
//
// MD4 is broken as a hash and is used here only because the protocol requires
// it (MS-NLMP 3.3.1, NTOWFv1).
func ntHash(pw []byte) (h [16]byte) {
	u := make([]byte, 0, 2*len(pw))
	for _, b := range pw {
		u = append(u, b, 0)
	}
	d := md4.New()
	d.Write(u)
	clear(u)
	d.Sum(h[:0])
	return h
}

// aliasString views b as a string without copying it, so that wiping b wipes
// the string too. The OS mount service takes a string (go-fileshare/automount
// Share.Password); a copy would stay in memory until the garbage collector
// reuses it. The string must not outlive the wipe of b, and must not be
// retained by the callee: automount passes it to the platform on the calling
// goroutine and keeps nothing of it.
func aliasString(b []byte) string {
	return unsafe.String(unsafe.SliceData(b), len(b))
}

// mountShare mounts the share in the file manager, with no dialog: the
// password goes to the OS mount service as a value (go-fileshare/automount),
// on a string that aliases pw so the caller's wipe covers it. A seam.
var mountShare = func(ctx context.Context, u *url.URL, user string, pw []byte, readOnly bool) (mounted, error) {
	return asMounted(automount.Mount(ctx, automount.Share{URL: u, User: user, Password: aliasString(pw)}, automount.Options{ReadOnly: readOnly}))
}

// asMounted keeps a nil *automount.Mounted from becoming a non-nil interface.
func asMounted(m *automount.Mounted, err error) (mounted, error) {
	if err != nil {
		return nil, err
	}
	return m, nil
}
