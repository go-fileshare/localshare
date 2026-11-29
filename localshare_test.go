package localshare

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	smb2 "github.com/cloudsoda/go-smb2"
	"github.com/go-fileshare/automount"
	exfat "github.com/go-filesystems/exfat"
	filesystem "github.com/go-filesystems/interface"
	"github.com/go-filesystems/smb"
	volume "github.com/go-volumes/interface"
)

const imageSize = 4 << 20

// newImage creates a 4 MiB image file, formatted with exFAT or left raw. The
// file is closed at the end of the test, never by the share.
func newImage(t *testing.T, format bool) *os.File {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(t.TempDir(), "i.img"), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	if err := f.Truncate(imageSize); err != nil {
		t.Fatal(err)
	}
	if format {
		fsys, err := exfat.FormatImage(f, imageSize, exfat.FormatConfig{Label: "TEST"})
		if err != nil {
			t.Fatal(err)
		}
		if err := fsys.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func opts() Options {
	return Options{Name: "vault", Every: 10 * time.Millisecond, Commit: func() error { return nil }}
}

// creds is a Credential sink that remembers the account, and the slice it was
// given (to check it is wiped).
type creds struct {
	url      *url.URL
	user     string
	pw       []byte // a copy, kept for the client
	given    []byte // the slice the sink was handed
	givenLen int
}

func (c *creds) sink(cr Credential) error {
	c.url, c.user, c.given, c.givenLen = cr.URL, cr.User, cr.Password, len(cr.Password)
	c.pw = append([]byte(nil), cr.Password...)
	return nil
}

func serve(t *testing.T, f *os.File, o Options) (*Share, *creds) {
	t.Helper()
	c := &creds{}
	o.Credential = c.sink
	s, err := ServeDevice(context.Background(), volume.File(f), o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Stop() })
	return s, c
}

func TestServeDeviceStartStop(t *testing.T) {
	f := newImage(t, true)
	s, c := serve(t, f, opts())
	if !strings.HasPrefix(s.URL(), "smb://127.0.0.1:") || !strings.HasSuffix(s.URL(), "/vault") {
		t.Fatalf("URL %q", s.URL())
	}
	if strings.Contains(s.URL(), "@") || s.url != c.url.String() {
		t.Fatalf("URL %q carries user information, or differs from the sink's %q", s.URL(), c.url)
	}
	if !userRE.MatchString(s.User()) || s.User() != c.user || s.MountPath() != "" {
		t.Fatalf("user %q (sink %q), mount %q", s.User(), c.user, s.MountPath())
	}
	if s.Err() != nil {
		t.Fatalf("Err while running: %v", s.Err())
	}
	host := hostOf(s)
	conn, err := net.DialTimeout("tcp", host, 5*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", host, err)
	}
	conn.Close()
	time.Sleep(50 * time.Millisecond) // let a few commits run
	select {
	case <-s.Done():
		t.Fatal("Done closed while running")
	default:
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := s.Stop(); err != nil { // idempotent
		t.Fatal(err)
	}
	<-s.Done()
	if s.Err() != nil {
		t.Fatal(s.Err())
	}
	if conn, err := net.DialTimeout("tcp", host, time.Second); err == nil {
		conn.Close()
		t.Fatal("still listening after Stop")
	}
	// The device was never closed, and the filesystem is intact on it.
	fsys, err := exfat.OpenReader(f, imageSize)
	if err != nil {
		t.Fatalf("filesystem after Stop: %v", err)
	}
	fsys.Close()
}

func hostOf(s *Share) string {
	return strings.TrimSuffix(strings.TrimPrefix(s.URL(), "smb://"), "/vault")
}

// The password reaches the sink and is wiped as soon as Serve returns.
func TestThePasswordIsWipedAfterHandover(t *testing.T) {
	f := newImage(t, true)
	s, c := serve(t, f, opts())
	if c.givenLen != 32 || len(c.pw) != 32 || allZero(c.pw) {
		t.Fatalf("the sink got %d bytes, %d copied, zero: %v", c.givenLen, len(c.pw), allZero(c.pw))
	}
	if !allZero(c.given) {
		t.Fatal("the slice handed to the sink still holds the password after Serve returned")
	}
	// The copy the sink made is a working password, so what was wiped was the
	// package's own.
	if _, err := dial(t, s, c, 0x0311, false); err != nil {
		t.Fatalf("the password the sink saw does not log in: %v", err)
	}
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func TestDefaults(t *testing.T) {
	o := Options{Name: "x"}.withDefaults()
	if o.Addr != DefaultAddr || o.ServerName != DefaultServerName || o.UserPrefix != DefaultUserPrefix {
		t.Fatalf("defaults: %+v", o)
	}
	o = Options{Name: "x", Addr: "[::1]:0", ServerName: "S", UserPrefix: "p-"}.withDefaults()
	if o.Addr != "[::1]:0" || o.ServerName != "S" || o.UserPrefix != "p-" {
		t.Fatalf("given values replaced: %+v", o)
	}
	// A custom prefix shapes the account name.
	f := newImage(t, true)
	op := opts()
	op.UserPrefix = "theca-"
	s, _ := serve(t, f, op)
	if !regexp.MustCompile(`^theca-[a-z2-7]{8}$`).MatchString(s.User()) {
		t.Fatalf("user %q", s.User())
	}
}

// countFS counts closes of a filesystem handed to Serve.
type countFS struct {
	filesystem.Filesystem
	closes atomic.Int32
}

func (c *countFS) Close() error { c.closes.Add(1); return c.Filesystem.Close() }

func TestServeRefusals(t *testing.T) {
	good := newImage(t, true)
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	with := func(f func(*Options)) Options { o := opts(); f(&o); return o }
	for name, o := range map[string]Options{
		"network address":      with(func(o *Options) { o.Addr = "0.0.0.0:0" }),
		"hostname":             with(func(o *Options) { o.Addr = "example.org:0" }),
		"bad address":          with(func(o *Options) { o.Addr = "nope" }),
		"empty name":           with(func(o *Options) { o.Name = "" }),
		"slash in name":        with(func(o *Options) { o.Name = "a/b" }),
		"backslash in name":    with(func(o *Options) { o.Name = `a\b` }),
		"negative every":       with(func(o *Options) { o.Every = -1 }),
		"every without commit": with(func(o *Options) { o.Every, o.Commit = 1, nil }),
		"commit without every": with(func(o *Options) { o.Every, o.Commit = 0, func() error { return nil } }),
		"port in use":          with(func(o *Options) { o.Addr = busy.Addr().String() }),
	} {
		// Serve takes ownership of the filesystem: every refusal closes it.
		fsys, err := exfat.OpenReader(good, imageSize)
		if err != nil {
			t.Fatal(err)
		}
		cf := &countFS{Filesystem: fsys}
		s, err := Serve(context.Background(), cf, o)
		if err == nil {
			s.Stop()
			t.Errorf("%s: accepted", name)
			continue
		}
		if cf.closes.Load() != 1 {
			t.Errorf("%s: the filesystem was closed %d times", name, cf.closes.Load())
		}
		// ServeDevice refuses the same option sets, before opening anything
		// (it defaults a missing Commit to the device's Sync, so that one is
		// not a refusal there, and the port is only found busy at Listen).
		if name != "port in use" && name != "every without commit" {
			opened := false
			od := o
			od.Open = func(r io.ReaderAt, size int64) (filesystem.Filesystem, error) {
				opened = true
				return exfat.OpenReader(r, size)
			}
			if s, err := ServeDevice(context.Background(), volume.File(good), od); err == nil {
				s.Stop()
				t.Errorf("%s: ServeDevice accepted", name)
			} else if opened && !strings.Contains(name, "name") {
				// (a bad share name is found by the SMB library, in Serve)
				t.Errorf("%s: ServeDevice opened the device before refusing", name)
			}
		}
	}
	if s, err := Serve(context.Background(), nil, opts()); err == nil {
		s.Stop()
		t.Error("a nil filesystem was served")
	}
	// Refusals left the device usable: it still serves.
	s, err := ServeDevice(context.Background(), volume.File(good), opts())
	if err != nil {
		t.Fatalf("after refusals: %v", err)
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
}

// badDevice is a Borrowed whose Size fails.
type badDevice struct{ volume.Borrowed }

func (badDevice) Size() (int64, error) { return 0, errors.New("no size") }

func TestServeDeviceRefusals(t *testing.T) {
	raw := newImage(t, false)
	_, err := ServeDevice(context.Background(), volume.File(raw), opts())
	if !errors.Is(err, ErrNoFilesystem) {
		t.Fatalf("raw device: %v", err)
	}
	if _, err := ServeDevice(context.Background(), nil, opts()); err == nil {
		t.Fatal("a nil device was served")
	}
	if _, err := ServeDevice(context.Background(), badDevice{volume.File(raw)}, opts()); err == nil || !strings.Contains(err.Error(), "no size") {
		t.Fatalf("size failure: %v", err)
	}
	// A custom opener is used and its failure is a refusal too.
	boom := errors.New("boom")
	o := opts()
	o.Open = func(io.ReaderAt, int64) (filesystem.Filesystem, error) { return nil, boom }
	if _, err := ServeDevice(context.Background(), volume.File(raw), o); !errors.Is(err, boom) || !errors.Is(err, ErrNoFilesystem) {
		t.Fatalf("custom opener failure: %v", err)
	}
}

// The opener gets a device it cannot close, and the default commit is the
// device's Sync.
type syncDevice struct {
	volume.Borrowed
	syncs atomic.Int32
}

func (d *syncDevice) Sync() error { d.syncs.Add(1); return d.Borrowed.Sync() }

func TestServeDeviceLendsAndSyncs(t *testing.T) {
	f := newImage(t, true)
	d := &syncDevice{Borrowed: volume.File(f)}
	var seen io.ReaderAt
	o := Options{Name: "vault", Every: 10 * time.Millisecond}
	o.Open = func(r io.ReaderAt, size int64) (filesystem.Filesystem, error) {
		seen = r
		return exfat.OpenReader(r, size)
	}
	s, err := ServeDevice(context.Background(), d, o)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := seen.(io.Closer); ok {
		t.Fatal("the opener was handed something with a Close")
	}
	time.Sleep(60 * time.Millisecond)
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	if d.syncs.Load() == 0 {
		t.Fatal("Every without Commit did not sync the device")
	}
	// A Commit of the owner's replaces the device's Sync.
	var commits atomic.Int32
	before := d.syncs.Load()
	o.Commit = func() error { commits.Add(1); return nil }
	s, err = ServeDevice(context.Background(), d, o)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	s.Stop()
	if commits.Load() == 0 || d.syncs.Load() != before {
		t.Fatalf("owner commits %d, device syncs %d -> %d", commits.Load(), before, d.syncs.Load())
	}
	// No Every: no commit at all.
	o.Every, o.Commit = 0, nil
	before = d.syncs.Load()
	s, err = ServeDevice(context.Background(), d, o)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	s.Stop()
	if d.syncs.Load() != before {
		t.Fatal("a share with no Every committed")
	}
}

func TestCheckAddr(t *testing.T) {
	for _, addr := range []string{"localhost:0", "127.0.0.1:0", "[::1]:4455", "127.9.9.9:1"} {
		if err := CheckAddr(addr, false); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
	for _, addr := range []string{"0.0.0.0:4455", "[::]:4455", "192.0.2.7:4455", "example.org:4455", ":4455"} {
		if err := CheckAddr(addr, false); err == nil || !strings.Contains(err.Error(), "Network") {
			t.Errorf("%s without Network: %v", addr, err)
		}
		if err := CheckAddr(addr, true); err != nil {
			t.Errorf("%s with Network: %v", addr, err)
		}
	}
	for _, network := range []bool{false, true} {
		if err := CheckAddr("nope", network); err == nil {
			t.Errorf("a malformed address passed (network %v)", network)
		}
	}
}

func TestLocalHost(t *testing.T) {
	for _, c := range []struct {
		in   net.Addr
		want string
	}{
		{&net.TCPAddr{IP: net.IPv4zero, Port: 4455}, "127.0.0.1:4455"},
		{&net.TCPAddr{IP: net.IPv6unspecified, Port: 4455}, "127.0.0.1:4455"},
		{&net.TCPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 4455}, "192.0.2.7:4455"},
		{&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4455}, "127.0.0.1:4455"},
		{&net.UnixAddr{Name: "sock", Net: "unix"}, "sock"},
	} {
		if got := localHost(c.in); got != c.want {
			t.Errorf("localHost(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

// dial opens an SMB session to the share as a client that is not ours.
func dial(t *testing.T, s *Share, c *creds, dialect uint16, signing bool) (*smb2.Share, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d := &smb2.Dialer{
		Negotiator: smb2.Negotiator{SpecifiedDialect: dialect, RequireMessageSigning: signing},
		Initiator:  &smb2.NTLMInitiator{User: c.user, Password: string(c.pw)},
	}
	sess, err := d.Dial(ctx, hostOf(s))
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { sess.Logoff() })
	return sess.Mount("vault")
}

// Beyond loopback the server requires signing AND encryption: a client that
// can do both is served, one that cannot encrypt (SMB 2.1) is refused.
func TestNetworkRequiresSigningAndEncryption(t *testing.T) {
	f := newImage(t, true)
	o := opts()
	o.Addr, o.Network = "0.0.0.0:0", true
	s, c := serve(t, f, o)
	if _, port, _ := net.SplitHostPort(s.Addr()); port == "" || !strings.HasPrefix(s.URL(), "smb://127.0.0.1:") {
		t.Fatalf("Addr %q, URL %q", s.Addr(), s.URL())
	}
	if !s.srv.RequireSigning || !s.srv.EncryptData {
		t.Fatalf("RequireSigning %v, EncryptData %v on the network", s.srv.RequireSigning, s.srv.EncryptData)
	}
	// 3.1.1, the client does not ask for signing: the server insists.
	fs, err := dial(t, s, c, 0x0311, false)
	if err != nil {
		t.Fatalf("a signing, encrypting client was refused: %v", err)
	}
	if err := fs.WriteFile("hello.txt", []byte("over the network"), 0o644); err != nil {
		t.Fatal(err)
	}
	if b, err := fs.ReadFile("hello.txt"); err != nil || string(b) != "over the network" {
		t.Fatalf("read back %q: %v", b, err)
	}
	fs.Umount()
	// 2.1 cannot encrypt: refused at the session or at the tree connect.
	if fs, err := dial(t, s, c, 0x0210, false); err == nil {
		fs.Umount()
		t.Fatal("a client that cannot encrypt reached the share")
	}
}

// A client FLUSH reaches the device's Sync: exfat v0.8.0 forwards Sync to the
// backing it was opened over (before, the flush stopped at the filesystem).
// There is no Every here, so no tick can be the one that synced.
func TestClientFlushReachesDeviceSync(t *testing.T) {
	f := newImage(t, true)
	d := &syncDevice{Borrowed: volume.File(f)}
	c := &creds{}
	s, err := ServeDevice(context.Background(), d, Options{Name: "vault", Credential: c.sink})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Stop() })
	fs, err := dial(t, s, c, 0x0311, false)
	if err != nil {
		t.Fatal(err)
	}
	h, err := fs.Create("flushed.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Write([]byte("durable")); err != nil {
		t.Fatal(err)
	}
	before := d.syncs.Load()
	if err := h.Sync(); err != nil {
		t.Fatal(err)
	}
	if d.syncs.Load() == before {
		t.Fatal("a client flush did not reach the device's Sync")
	}
	h.Close()
	fs.Umount()
}

// On loopback signing is required and nothing more: encryption is not
// imposed, so a 2.1 client that signs is served.
func TestLoopbackRequiresSigningOnly(t *testing.T) {
	f := newImage(t, true)
	s, c := serve(t, f, opts())
	if !s.srv.RequireSigning || s.srv.EncryptData {
		t.Fatalf("RequireSigning %v, EncryptData %v on loopback", s.srv.RequireSigning, s.srv.EncryptData)
	}
	for _, dialect := range []uint16{0x0210, 0x0302, 0x0311} {
		fs, err := dial(t, s, c, dialect, false)
		if err != nil {
			t.Fatalf("dialect %#x: a loopback client was refused: %v", dialect, err)
		}
		if err := fs.WriteFile("hello.txt", []byte("signed"), 0o644); err != nil {
			t.Fatalf("dialect %#x: %v", dialect, err)
		}
		fs.Umount()
	}
}

func TestReadOnly(t *testing.T) {
	f := newImage(t, true)
	o := opts()
	o.ReadOnly = true
	s, c := serve(t, f, o)
	fs, err := dial(t, s, c, 0x0311, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.WriteFile("no.txt", []byte("x"), 0o644); err == nil {
		t.Fatal("a write reached a read-only share")
	}
	fs.Umount()
}

func TestShareEndsOnAFailure(t *testing.T) {
	boom := errors.New("boom")

	// The commit failing ends the share and reports it.
	f := newImage(t, true)
	o := opts()
	o.Commit = func() error { return boom }
	s, err := ServeDevice(context.Background(), volume.File(f), o)
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, s)
	if !errors.Is(s.Err(), boom) || !errors.Is(s.Stop(), boom) {
		t.Fatalf("commit failure: Err %v", s.Err())
	}

	// The server failing ends it too.
	saved := serveSMB
	t.Cleanup(func() { serveSMB = saved })
	serveSMB = func(*smb.Server, net.Listener) error { return boom }
	s, err = ServeDevice(context.Background(), volume.File(f), opts())
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, s)
	if !errors.Is(s.Err(), boom) || !errors.Is(s.Stop(), boom) {
		t.Fatalf("server failure: Err %v", s.Err())
	}
	serveSMB = saved

	// The context ending ends it, with no error.
	ctx, cancel := context.WithCancel(context.Background())
	s, err = ServeDevice(ctx, volume.File(f), opts())
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	waitDone(t, s)
	if s.Err() != nil || s.Stop() != nil {
		t.Fatalf("context end: %v", s.Err())
	}
}

// waitDone waits for the share to end by itself, and fails rather than hangs
// when it does not.
func waitDone(t *testing.T, s *Share) {
	t.Helper()
	select {
	case <-s.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the share did not end")
	}
}

func TestCredentialSinkFailureAbortsEverything(t *testing.T) {
	f := newImage(t, true)
	boom := errors.New("boom")
	fsys, err := exfat.OpenReader(f, imageSize)
	if err != nil {
		t.Fatal(err)
	}
	cf := &countFS{Filesystem: fsys}
	o := opts()
	o.Addr = "127.0.0.1:0"
	var given []byte
	o.Credential = func(c Credential) error { given = c.Password; return boom }
	s, err := Serve(context.Background(), cf, o)
	if s != nil || !errors.Is(err, boom) || !strings.Contains(err.Error(), "credential sink") {
		t.Fatalf("sink failure: %v %v", s, err)
	}
	if cf.closes.Load() != 1 || !allZero(given) {
		t.Fatalf("closes %d, password wiped: %v", cf.closes.Load(), allZero(given))
	}
}

// fakeMount records what Serve asked of the OS mount.
type fakeMount struct {
	url, user string
	pw        []byte // the slice Serve passed: wiped once Serve returns
	pwLen     int
	readOnly  bool
	unmounted bool
	unmountTo error
	order     *[]string
	reveals   atomic.Int64
	revealErr error
}

func (m *fakeMount) Path() string { return "/Volumes/vault" }
func (m *fakeMount) Reveal() error {
	m.reveals.Add(1)
	return m.revealErr
}
func (m *fakeMount) Unmount(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err() // a stopped context must not reach the unmount
	}
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("unmount has no deadline")
	}
	m.unmounted = true
	if m.order != nil {
		*m.order = append(*m.order, "unmount")
	}
	return m.unmountTo
}

func withFakeMount(t *testing.T, fm *fakeMount, mountErr error) {
	t.Helper()
	saved := mountShare
	t.Cleanup(func() { mountShare = saved })
	mountShare = func(ctx context.Context, u *url.URL, user string, pw []byte, readOnly bool) (mounted, error) {
		fm.url, fm.user, fm.pw, fm.pwLen, fm.readOnly = u.String(), user, pw, len(pw), readOnly
		if mountErr != nil {
			return nil, mountErr
		}
		return fm, nil
	}
}

func TestMount(t *testing.T) {
	f := newImage(t, true)
	fm := &fakeMount{}
	withFakeMount(t, fm, nil)
	o := opts()
	o.Mount, o.ReadOnly = true, true
	ctx, cancel := context.WithCancel(context.Background())
	s, err := ServeDevice(ctx, volume.File(f), o)
	if err != nil {
		t.Fatal(err)
	}
	if s.MountPath() != "/Volumes/vault" {
		t.Fatalf("MountPath %q", s.MountPath())
	}
	time.Sleep(30 * time.Millisecond)
	cancel() // the stop context is cancelled, the unmount must still run
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(fm.url, "smb://127.0.0.1:") || !strings.HasSuffix(fm.url, "/vault") || fm.user != s.User() || !userRE.MatchString(fm.user) || fm.pwLen != 32 || !fm.readOnly {
		t.Fatalf("mounted %q as %q (password %d bytes, read-only %v)", fm.url, fm.user, fm.pwLen, fm.readOnly)
	}
	if !fm.unmounted {
		t.Fatal("not unmounted at Stop")
	}
	if !allZero(fm.pw) {
		t.Fatal("the password handed to the mount service was not wiped")
	}
}

// Stop is ordered: unmount, then server close, then filesystem close.
func TestStopOrder(t *testing.T) {
	f := newImage(t, true)
	var order []string
	fm := &fakeMount{order: &order}
	withFakeMount(t, fm, nil)
	fsys, err := exfat.OpenReader(f, imageSize)
	if err != nil {
		t.Fatal(err)
	}
	o := opts()
	o.Mount = true
	// While the unmount runs the server must still answer.
	var answeredDuringUnmount bool
	var s *Share
	fm2 := &orderMount{fakeMount: fm, probe: func() {
		conn, err := net.DialTimeout("tcp", hostOf(s), time.Second)
		if err == nil {
			conn.Close()
			answeredDuringUnmount = true
		}
	}}
	saved := mountShare
	t.Cleanup(func() { mountShare = saved })
	mountShare = func(context.Context, *url.URL, string, []byte, bool) (mounted, error) { return fm2, nil }
	s, err = Serve(context.Background(), &orderFS{Filesystem: fsys, order: &order}, o)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	if !answeredDuringUnmount {
		t.Fatal("the server had already stopped when the unmount ran")
	}
	if got := strings.Join(order, ","); got != "unmount,fsclose" {
		t.Fatalf("stop order %q", got)
	}
}

type orderMount struct {
	*fakeMount
	probe func()
}

func (m *orderMount) Unmount(ctx context.Context) error {
	m.probe()
	return m.fakeMount.Unmount(ctx)
}

type orderFS struct {
	filesystem.Filesystem
	order *[]string
}

func (o *orderFS) Close() error {
	*o.order = append(*o.order, "fsclose")
	return o.Filesystem.Close()
}

func TestMountFailures(t *testing.T) {
	f := newImage(t, true)
	boom := errors.New("boom")
	o := opts()
	o.Mount = true

	// A mount that fails leaves nothing running and says so.
	withFakeMount(t, &fakeMount{}, boom)
	fsys, err := exfat.OpenReader(f, imageSize)
	if err != nil {
		t.Fatal(err)
	}
	cf := &countFS{Filesystem: fsys}
	s, err := Serve(context.Background(), cf, o)
	if s != nil || !errors.Is(err, boom) || !strings.Contains(err.Error(), "mounting smb://127.0.0.1:") || cf.closes.Load() != 1 {
		t.Fatalf("mount failure: %v %v (closes %d)", s, err, cf.closes.Load())
	}

	// An unmount that fails is reported, and the filesystem is still closed.
	withFakeMount(t, &fakeMount{unmountTo: boom}, nil)
	s, err = ServeDevice(context.Background(), volume.File(f), o)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Stop(); !errors.Is(err, boom) || !strings.Contains(err.Error(), "unmounting /Volumes/vault") {
		t.Fatalf("unmount failure: %v", err)
	}
}

func TestMountShareDefault(t *testing.T) {
	// The real seam reaches automount: a URL it refuses comes back as an
	// error and a nil interface, never a typed nil.
	m, err := mountShare(context.Background(), &url.URL{Scheme: "http", Host: "127.0.0.1:1", Path: "/x"}, "u", []byte("p"), false)
	if err == nil || m != nil {
		t.Fatalf("http URL: %v %v", m, err)
	}
	if m, err := asMounted(&automount.Mounted{}, nil); err != nil || m == nil {
		t.Fatalf("asMounted: %v %v", m, err)
	}
}

// userRE is what an account name looks like with the default prefix.
var userRE = regexp.MustCompile(`^share-[a-z2-7]{8}$`)

// Every share has its own account name: macOS replays a stale credential for a
// fixed name on 127.0.0.1 and fails the second mount with errno 80.
func TestEveryShareHasItsOwnAccountName(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		u := newUser(DefaultUserPrefix)
		if !userRE.MatchString(u) || seen[u] {
			t.Fatalf("name %q (a repeat: %v)", u, seen[u])
		}
		seen[u] = true
	}
	// And a running share serves exactly its own name and password.
	f := newImage(t, true)
	s1, c1 := serve(t, f, opts())
	s1.Stop()
	s2, c2 := serve(t, f, opts())
	if c1.user == c2.user || bytes.Equal(c1.pw, c2.pw) {
		t.Fatalf("two shares share an account: %q %q", c1.user, c2.user)
	}
	if _, err := dial(t, s2, c2, 0x0311, false); err != nil {
		t.Fatalf("its own account does not log in: %v", err)
	}
	if _, err := dial(t, s2, &creds{user: c1.user, pw: c2.pw}, 0x0311, false); err == nil {
		t.Fatal("another share's account name logged in")
	}
	if _, err := dial(t, s2, &creds{user: c2.user, pw: c1.pw}, 0x0311, false); err == nil {
		t.Fatal("another share's password logged in")
	}
}

// MD4(UTF16LE("password")), the NT hash every NTLM reference lists.
func TestNTHash(t *testing.T) {
	h := ntHash([]byte("password"))
	if got := fmt.Sprintf("%x", h[:]); got != "8846f7eaee8fb117ad06bdd830b7586c" {
		t.Fatalf("NT hash of %q = %s", "password", got)
	}
	if got := fmt.Sprintf("%x", ntHash(nil)); got != "31d6cfe0d16ae931b73c59d7e0c089c0" {
		t.Fatalf("NT hash of the empty password = %s", got)
	}
}

func TestAliasStringSharesTheBytes(t *testing.T) {
	b := []byte("secret")
	s := aliasString(b)
	if s != "secret" {
		t.Fatalf("alias %q", s)
	}
	clear(b)
	if s != "\x00\x00\x00\x00\x00\x00" {
		t.Fatalf("wiping the bytes left %q in the string", s)
	}
}

// A write of exactly 64 KiB as the FIRST request on a handle is served at every
// dialect (go-filesystems/smb#70, fixed in smb v0.17.1).
func TestFirstWriteOf64KiB(t *testing.T) {
	f := newImage(t, true)
	s, c := serve(t, f, opts())
	data := make([]byte, 64<<10)
	for i := range data {
		data[i] = byte(i * 7)
	}
	for _, dialect := range []uint16{0x0210, 0x0302, 0x0311} {
		fs, err := dial(t, s, c, dialect, false)
		if err != nil {
			t.Fatalf("dialect %#x: %v", dialect, err)
		}
		name := fmt.Sprintf("first-%x.bin", dialect)
		fh, err := fs.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := fh.Write(data); err != nil || n != len(data) {
			t.Fatalf("dialect %#x: a first write of %d bytes: %d, %v", dialect, len(data), n, err)
		}
		if err := fh.Close(); err != nil {
			t.Fatal(err)
		}
		if got, err := fs.ReadFile(name); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("dialect %#x: read back %d bytes: %v", dialect, len(got), err)
		}
		fs.Umount()
	}
}

// Fuzz the one parser here: whatever CheckAddr accepts without Network is a
// loopback address, and it never panics.
func FuzzCheckAddr(f *testing.F) {
	for _, s := range []string{"127.0.0.1:0", "localhost:80", "[::1]:1", "0.0.0.0:1", "[::]:1", "example.org:1", "nope", "", ":", "[", "1.2.3.4:", "[fe80::1%en0]:1", "127.0.0.1:99999", "LOCALHOST:1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, addr string) {
		err := CheckAddr(addr, false)
		if err != nil {
			if CheckAddr(addr, true) == nil && !strings.Contains(err.Error(), "Network") {
				t.Fatalf("%q: refused for a reason other than Network: %v", addr, err)
			}
			return
		}
		host, _, serr := net.SplitHostPort(addr)
		if serr != nil {
			t.Fatalf("%q accepted but unparsable: %v", addr, serr)
		}
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			t.Fatalf("%q accepted without Network but is not loopback", addr)
		}
	})
}
