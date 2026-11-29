// Copyright (c) 2026, the go-fileshare/localshare authors. All rights reserved.
// Use of this source code is governed by a BSD-3-Clause license that can be
// found in the LICENSE file.

// Package localshare serves a filesystem that lives in this process, a
// volume lent by its owner, over SMB, and optionally mounts it in the file
// manager of this machine.
//
// It is the generic half of go-theca/theca's former share package: any
// program that holds a disk image or an unlocked encrypted container and
// wants to show it in the Finder, Files or Explorer can link it.
//
//   - One random account is drawn per share (macOS replays a stale
//     credential for a fixed name on 127.0.0.1, which made the second mount
//     of a session fail with errno 80), and one random 24-byte password. The
//     password is held as bytes, never as a string the package keeps; it
//     reaches the owner through a Credential sink and the OS mount service.
//     The copy the Share keeps for RevealPassword (a "show password" button)
//     is wiped at Stop.
//   - The address must be loopback unless Options.Network is set. Every
//     session signs; beyond loopback, signing and encryption are both
//     required (MS-SMB2 3.3.5.4 and 3.3.5.5, 3.3.5.2.11).
//   - Stop is ordered: unmount (its own 30 s budget, on a live context), then
//     server close, then filesystem close. The volume is never closed by this
//     package: ServeDevice takes a volume.Borrowed, which has no Close, and
//     the owner commits and wipes after Stop returns.
//   - The owner supplies the commit: Options.Commit is called every
//     Options.Every, and a failure ends the share.
//
// The decrypted bytes never leave the process: this is a library linked into
// the owner, not a daemon the owner hands data to.
package localshare

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-fileshare/automount"
	exfat "github.com/go-filesystems/exfat"
	filesystem "github.com/go-filesystems/interface"
	"github.com/go-filesystems/smb"
	volume "github.com/go-volumes/interface"
)

// DefaultAddr is the address served when Options.Addr is empty: a free port
// on the loopback interface.
const DefaultAddr = "127.0.0.1:0"

// DefaultServerName is the NetBIOS-style name the server shows clients when
// Options.ServerName is empty.
const DefaultServerName = "LOCALSHARE"

// DefaultUserPrefix starts the account name when Options.UserPrefix is empty.
const DefaultUserPrefix = "share-"

// unmountTimeout bounds the unmount at Stop: a client that never answers must
// not hold the volume open forever.
const unmountTimeout = 30 * time.Second

// ErrNoFilesystem is returned (wrapped) by ServeDevice when the default
// opener finds no exFAT filesystem on the device.
var ErrNoFilesystem = errors.New("the device holds no exFAT filesystem")

// ErrNotMounted is returned by Share.Reveal when the share was not mounted
// (Options.Mount false) or has been stopped. It is automount.ErrNotMounted,
// so errors.Is matches either.
var ErrNotMounted = automount.ErrNotMounted

// Credential is what a share's account is, handed once to Options.Credential.
// It never contains user information in the URL.
type Credential struct {
	// URL is smb://host:port/name as a client on this machine reaches it. With
	// an unspecified listen address (0.0.0.0, [::]) it names 127.0.0.1 on the
	// same port; a client elsewhere uses this machine's address and that port.
	URL *url.URL
	// User is the account name: the prefix and 8 random characters.
	User string
	// Password is the account password, 32 characters of the URL-safe base64
	// alphabet. It is wiped (overwritten with zeros) as soon as Serve returns,
	// so a sink that needs it later must copy it, into memory it can wipe.
	Password []byte
}

// Options configures Serve and ServeDevice. The zero value is not usable:
// Name is required.
type Options struct {
	// Addr is the address to listen on. Empty means DefaultAddr. Anything but
	// a loopback address needs Network.
	Addr string
	// Name is the share name (required, no path separator: the SMB server
	// refuses an empty one or one with a separator): the last element of the
	// URL.
	Name string
	// ServerName is the name the server gives itself in the NTLM challenge.
	// Empty means DefaultServerName.
	ServerName string
	// UserPrefix starts the account name. Empty means DefaultUserPrefix.
	UserPrefix string
	// Network allows an Addr that is not loopback. It is not a plain switch:
	// the server then REQUIRES message signing and encryption of every session
	// and of the share (smb RequireSigning, EncryptData and RequireEncryption),
	// so a client that cannot do both is refused. Anyone who can reach the
	// address and holds the password can read and write the volume's files.
	// False: Addr must be loopback.
	Network bool
	// Mount mounts the share in the file manager of this machine, with no
	// password dialog (go-fileshare/automount).
	Mount bool
	// ReadOnly serves the share read-only, and mounts it read-only where the
	// platform can (macOS; elsewhere the mount is refused rather than done
	// read-write).
	ReadOnly bool
	// Every is how often Commit is called; zero means never.
	Every time.Duration
	// Commit makes what was written durable: the owner's own commit (a journal
	// write, an fsync). It is called every Every, from one goroutine at a
	// time, and an error ends the share (Done closes, Err returns it). It is
	// required with Every, and refused without it. ServeDevice defaults it to
	// the device's Sync.
	Commit func() error
	// Credential, if set, receives the account once, before the server
	// accepts a connection and before the mount. An error from it aborts
	// Serve with nothing left running.
	Credential func(Credential) error
	// Open opens the filesystem on a device for ServeDevice. Nil means exFAT
	// only, so a device with anything else on it is refused (ErrNoFilesystem):
	// the decrypted bytes of a vault are not served as whatever they look like.
	// Pass github.com/go-filesystems/detect's Open, wrapped, to serve any
	// registered type.
	Open func(r io.ReaderAt, size int64) (filesystem.Filesystem, error)
}

// withDefaults fills the empty strings.
func (o Options) withDefaults() Options {
	if o.Addr == "" {
		o.Addr = DefaultAddr
	}
	if o.ServerName == "" {
		o.ServerName = DefaultServerName
	}
	if o.UserPrefix == "" {
		o.UserPrefix = DefaultUserPrefix
	}
	return o
}

// check refuses an option set that cannot be served.
func (o Options) check() error {
	if err := CheckAddr(o.Addr, o.Network); err != nil {
		return err
	}
	switch {
	case o.Every < 0:
		return errors.New("localshare: Every must not be negative")
	case o.Every > 0 && o.Commit == nil:
		return errors.New("localshare: Every needs a Commit")
	case o.Every == 0 && o.Commit != nil:
		return errors.New("localshare: a Commit needs Every to say how often")
	}
	return nil
}

// mounted is what a mount hands back: automount.Mounted, or a test's fake.
type mounted interface {
	Path() string
	Unmount(ctx context.Context) error
	Reveal() error
}

// serveSMB is a seam the tests replace.
var serveSMB = func(srv *smb.Server, ln net.Listener) error { return srv.Serve(ln) }

// Share is a running share. Create one with Serve or ServeDevice; end it with
// Stop.
type Share struct {
	url  string
	addr string
	user string
	mnt  mounted
	srv  *smb.Server
	fsys io.Closer

	mu      sync.RWMutex // guards pw and stopped
	pw      []byte       // the Share's own copy, for RevealPassword; wiped at Stop
	stopped bool

	stopCh   chan struct{}
	done     chan struct{}
	loopErr  error // written before done closes
	stopOnce sync.Once
	stopErr  error
}

// ServeDevice opens the filesystem on dev (Options.Open, default exFAT only)
// and serves it as Serve does. dev is never closed: a Borrowed has no Close,
// and the filesystem opened over it is closed at Stop without reaching it.
// With Every set and no Commit, the device's Sync is the commit.
//
// A device with no filesystem the opener accepts is refused with
// ErrNoFilesystem. On any error nothing is left running and dev is untouched.
func ServeDevice(ctx context.Context, dev volume.Borrowed, o Options) (*Share, error) {
	if dev == nil {
		return nil, errors.New("localshare: ServeDevice needs a device")
	}
	size, err := dev.Size()
	if err != nil {
		return nil, fmt.Errorf("localshare: device size: %w", err)
	}
	open := o.Open
	if open == nil {
		open = exfat.OpenReader
	}
	if o.Every > 0 && o.Commit == nil {
		o.Commit = dev.Sync
	}
	o = o.withDefaults()
	if err := o.check(); err != nil {
		return nil, err // before the open: a refused option set opens nothing
	}
	fsys, err := open(volume.Lend(dev), size)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoFilesystem, err)
	}
	return Serve(ctx, fsys, o)
}

// Serve serves fsys over SMB on o.Addr, and with o.Mount mounts it. ctx bounds
// the mount and, when it ends, ends the share (Done closes, Err is nil); Stop
// must still be called.
//
// Serve takes ownership of fsys: Stop closes it, and so does every error
// return. Closing it must not close what it was opened over (the contract of
// go-filesystems' OpenReader constructors).
func Serve(ctx context.Context, fsys filesystem.Filesystem, o Options) (*Share, error) {
	if fsys == nil {
		return nil, errors.New("localshare: Serve needs a filesystem")
	}
	o = o.withDefaults()
	if err := o.check(); err != nil {
		return nil, errors.Join(err, fsys.Close())
	}
	ln, err := net.Listen("tcp", o.Addr)
	if err != nil {
		return nil, errors.Join(err, fsys.Close())
	}
	pw := base64.RawURLEncoding.AppendEncode(nil, randomBytes(24))
	defer clear(pw) // the password is wiped on every way out
	hash := ntHash(pw)
	defer clear(hash[:])
	user := newUser(o.UserPrefix)
	u := &url.URL{Scheme: "smb", Host: localHost(ln.Addr()), Path: "/" + o.Name}

	srv := smb.New()
	srv.SetName(o.ServerName)
	// The server holds the NT hash, never the password: NTLMv2 needs only
	// MD4(UTF16LE(password)) (go-filesystems/smb AddUserHash).
	// The error of AddUserHash is a hash that is not 16 bytes: this one is an
	// array of 16.
	_ = srv.AddUserHash(user, hash[:])
	shareOpts := []smb.ShareOption{smb.AllowUsers(user)}
	// Every session signs, on loopback too: a local process that could answer
	// on the port before this server, or tamper with the stream, cannot forge a
	// reply without the session key. MS-SMB2 3.3.5.4: the server sets
	// SMB2_NEGOTIATE_SIGNING_REQUIRED and refuses an unsigned request.
	srv.RequireSigning = true
	if o.Network {
		// Beyond loopback, signing AND encryption: a session that does not
		// encrypt is refused, and so is a share reached without encryption
		// (MS-SMB2 3.3.5.5 and 3.3.5.2.11: EncryptData, and the share's
		// EncryptData flag).
		srv.EncryptData = true
		shareOpts = append(shareOpts, smb.RequireEncryption())
	}
	if o.ReadOnly {
		shareOpts = append(shareOpts, smb.ReadOnly())
	}
	if err := srv.Share(o.Name, fsys, shareOpts...); err != nil {
		return nil, errors.Join(err, ln.Close(), fsys.Close())
	}
	if o.Credential != nil {
		if err := o.Credential(Credential{URL: u, User: user, Password: pw}); err != nil {
			return nil, errors.Join(fmt.Errorf("localshare: credential sink: %w", err), ln.Close(), fsys.Close())
		}
	}
	s := &Share{
		url: u.String(), addr: ln.Addr().String(), user: user, srv: srv, fsys: fsys,
		pw: slices.Clone(pw), stopCh: make(chan struct{}), done: make(chan struct{}),
	}
	served := make(chan error, 1)
	// The function is read here, not in the goroutine: a test replaces
	// serveSMB and restores it, and a late-starting goroutine would read it
	// concurrently (a data race on arm64 CI in the theca original).
	serve := serveSMB
	go func() { served <- serve(srv, ln) }()
	if o.Mount {
		m, err := mountShare(ctx, u, user, pw, o.ReadOnly)
		if err != nil {
			srv.Close()
			return nil, errors.Join(fmt.Errorf("mounting %s: %w", s.url, err), fsys.Close())
		}
		s.mnt = m
	}
	go s.loop(ctx, o.Commit, served, o.Every)
	return s, nil
}

// randomBytes draws n bytes from the system's secure source. crypto/rand.Read
// does not fail since Go 1.24: it ends the process instead.
func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// newUser draws an account name: the prefix and 8 base32 characters (lower
// case, [a-z2-7]), valid for SMB and NTLM and in the `.\name` form Windows
// takes.
func newUser(prefix string) string {
	return prefix + strings.ToLower(base32.StdEncoding.EncodeToString(randomBytes(5)))
}

// loop commits every tick until the context ends or Stop is called (no
// error), or the server or a commit fails (that error).
func (s *Share) loop(ctx context.Context, commit func() error, served <-chan error, every time.Duration) {
	defer close(s.done)
	var tick <-chan time.Time // nil with no commit: never fires
	if every > 0 {
		t := time.NewTicker(every)
		defer t.Stop()
		tick = t.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stopCh:
			return
		case err := <-served:
			s.loopErr = err
			return
		case <-tick:
			if err := commit(); err != nil {
				s.loopErr = err
				return
			}
		}
	}
}

// URL is the share's address as a client on this machine reaches it, for
// example smb://127.0.0.1:58738/theca. It carries no user information.
func (s *Share) URL() string { return s.url }

// Addr is the address the share listens on, as bound, for example
// 0.0.0.0:4455.
func (s *Share) Addr() string { return s.addr }

// User is the account name of this share: the prefix and 8 random characters,
// different for every Serve. There is deliberately no password accessor that
// returns a string: see Credential and RevealPassword.
func (s *Share) User() string { return s.user }

// RevealPassword calls fn with a copy of the account password, for a "show
// password" button. The copy is wiped as soon as fn returns, so fn must not
// keep or retain it, and must convert it to a string only for as long as it
// is shown. fn is not called when the share has been stopped (the password
// is wiped at Stop), and Stop waits for a running fn. Calling Stop from fn
// deadlocks.
func (s *Share) RevealPassword(fn func(password []byte)) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.stopped {
		return
	}
	cp := slices.Clone(s.pw)
	defer clear(cp)
	fn(cp)
}

// Reveal opens the mounted share in the operating system's file manager
// (go-fileshare/automount Mounted.Reveal: argv only, no shell). It returns
// ErrNotMounted when Options.Mount was false or the share has been stopped.
func (s *Share) Reveal() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.stopped || s.mnt == nil {
		return ErrNotMounted
	}
	return s.mnt.Reveal()
}

// MountPath is where the share is mounted, or "" when it is not.
func (s *Share) MountPath() string {
	if s.mnt == nil {
		return ""
	}
	return s.mnt.Path()
}

// Done is closed when the share ends by itself: its context ended, the server
// failed or a commit failed. Stop closes it too.
func (s *Share) Done() <-chan struct{} { return s.done }

// Err is the error that ended the share, nil while it runs or when it ended
// without one. Read it after Done is closed.
func (s *Share) Err() error {
	select {
	case <-s.done:
		return s.loopErr
	default:
		return nil
	}
}

// Stop unmounts (own 30 s context, so a cancelled ctx does not cut it short),
// closes the server, then closes the filesystem. It never closes the volume:
// the owner commits and wipes after Stop returns. It returns the error that
// ended the share, if any, joined with the stop errors; calling it again
// returns the same result.
func (s *Share) Stop() error {
	s.stopOnce.Do(func() {
		close(s.stopCh)
		<-s.done
		err := s.loopErr
		s.mu.Lock() // waits for a RevealPassword in flight
		s.stopped = true
		clear(s.pw)
		s.pw = nil
		s.mu.Unlock()
		// Unmount first, while the server still answers: the client flushes
		// what it holds through it.
		if s.mnt != nil {
			uctx, cancel := context.WithTimeout(context.Background(), unmountTimeout)
			if uerr := s.mnt.Unmount(uctx); uerr != nil {
				err = errors.Join(err, fmt.Errorf("unmounting %s: %w", s.mnt.Path(), uerr))
			}
			cancel()
		}
		// Closing the server only stops the listener: its own error says
		// nothing about the data, which the filesystem close commits.
		s.srv.Close()
		s.stopErr = errors.Join(err, s.fsys.Close())
	})
	return s.stopErr
}
