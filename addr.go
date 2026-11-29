// Copyright (c) 2026, the go-fileshare/localshare authors. All rights reserved.
// Use of this source code is governed by a BSD-3-Clause license that can be
// found in the LICENSE file.

package localshare

import (
	"fmt"
	"net"
	"strconv"
)

// CheckAddr refuses a malformed address, and unless network is set one that is
// not on the loopback interface: the share carries bytes that exist decrypted
// only in this process, and beyond loopback it is served only with signing
// and encryption required (Options.Network). "localhost" counts as loopback.
func CheckAddr(addr string, network bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); !network && host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("address %s: only a loopback address is served (the data is decrypted); Network serves another one, with signing and encryption required", addr)
	}
	return nil
}

// localHost is the host:port a client on this machine reaches a listener at:
// the listener's own address, except that an unspecified IP (0.0.0.0, ::) is
// not somewhere a client can connect, so it becomes 127.0.0.1 on the same
// port. (Go binds both of them dual-stack, so 127.0.0.1 reaches either.)
func localHost(a net.Addr) string {
	t, ok := a.(*net.TCPAddr)
	if !ok || !t.IP.IsUnspecified() {
		return a.String()
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(t.Port))
}
