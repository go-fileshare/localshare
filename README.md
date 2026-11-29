# localshare

Show a disk image, or an unlocked encrypted container, in the file manager:
serve it over SMB on the loopback interface, with a fresh account per share,
and mount it with no dialog.

```go
import "github.com/go-fileshare/localshare"

s, err := localshare.ServeDevice(ctx, dev, localshare.Options{ // dev is a volume.Borrowed
    Mount:      true,
    Every:      time.Second,         // commit tick; Commit nil = dev.Sync
    Credential: func(c localshare.Credential) error { return nil },
})
if err != nil { /* nothing is left running */ }
defer s.Stop()
fmt.Println(s.URL(), s.MountPath())
```

This is the generic half of `go-theca/theca`'s `share` package, extracted so
that any program that holds a device can use it. It serves exFAT today (see
`Options.Open`).

## API

```go
type Credential struct {
    URL      *url.URL
    User     string
    Password []byte // wiped when Serve returns: copy it if you need it
}

type Options struct {
    Addr, Name, ServerName, UserPrefix string
    Network, Mount, ReadOnly bool
    Every  time.Duration
    Commit func() error
    Credential func(Credential) error
    Open func(r io.ReaderAt, size int64) (filesystem.Filesystem, error) // nil = exFAT only
}

func ServeDevice(ctx context.Context, dev volume.Borrowed, o Options) (*Share, error)
func Serve(ctx context.Context, fsys filesystem.Filesystem, o Options) (*Share, error)
func CheckAddr(addr string, network bool) error

func (s *Share) URL() string
func (s *Share) Addr() string
func (s *Share) User() string
func (s *Share) MountPath() string
func (s *Share) Reveal() error                     // open the mount in the file manager; ErrNotMounted if not mounted or stopped
func (s *Share) RevealPassword(fn func([]byte))    // copy wiped when fn returns; not called after Stop
func (s *Share) Done() <-chan struct{}
func (s *Share) Err() error
func (s *Share) Stop() error
```

- `ServeDevice` serves a `volume.Borrowed` (go-volumes/interface): it never
  closes it, because a `Borrowed` has no `Close`. It refuses a device that is
  not exFAT with `ErrNoFilesystem`. `Serve` takes ownership of the filesystem
  and closes it on every error and in `Stop`.
- `Stop` is ordered: unmount (with its own 30 s budget, on a live context),
  then close the SMB server, then close the filesystem. The server must still
  answer while the unmount flushes.
- A failing `Commit` ends the share (`Done` closes, `Err` returns the cause).
  With `Every > 0` and no `Commit`, `ServeDevice` commits with `dev.Sync`.
  `Every < 0`, `Every > 0` without a commit, and a commit without `Every` are
  refused.
- `Name` is the SMB share name; the SMB library refuses an empty name, a name
  with a path separator, and a nil filesystem.

## Security

- **Account.** Every share gets a random account (`UserPrefix` plus 8 base32
  characters) and a random 24-byte password. A new account per share avoids a
  stale credential in the macOS keychain (errno 80, theca v0.10.2).
- **Password.** It is held as `[]byte`. There is no string accessor: the ways
  out are the `Credential` sink, called once (its slice is wiped when `Serve`
  returns), and `RevealPassword`, which hands a copy to a callback and wipes
  it when the callback returns; the Share's own copy is wiped at `Stop`, after
  which the callback is not called. The SMB server receives only the NT hash
  (MD4 of the UTF-16LE password), never the password. A sink that stores the
  password stores a secret: do not write it in plaintext.
- **Signing and encryption.** Signing is always required. With `Network`,
  SMB3 encryption is required too (`EncryptData` and `RequireEncryption`).
  Loopback shares do not encrypt: the traffic never leaves the machine.
- **Address.** `CheckAddr` accepts only loopback addresses unless `Network` is
  set (`localhost` or a loopback IP); any other host name is refused without
  being resolved. It is fuzzed.
- **Read-only.** `ReadOnly` is enforced by the server on every platform. The
  mount-time read-only flag exists on macOS only; elsewhere a read-only mount
  is refused with `ErrReadOnlyUnsupported` rather than silently writable.

## Known limits

- With go-filesystems/exfat v0.8.0 or later a client FLUSH reaches the
  device's `Sync` (tested). A flush is not a full commit: the owner's `Commit`
  still runs on the `Every` tick only.
- Only exFAT is served by default; pass `Options.Open` for another filesystem.
- The mount backend is macOS today (go-fileshare/automount); on other systems
  `Mount: true` returns that package's error and serving without mounting
  works everywhere.

## Tests

- 100% statement coverage on linux, macOS and windows in CI, mutation-swept
  with mutsweep, `FuzzCheckAddr` with a committed corpus, govulncheck.
- A real SMB client (cloudsoda/go-smb2) connects to the server in the tests,
  including the signing and encryption policies.
- `LOCALSHARE_LIVE=1 go test -run TestLive -v .` serves three temporary exFAT
  images through `volume.File`, mounts them all at once, writes and reads
  64 KiB through each mount, stops, and re-reads the file from the image.

## Bibliography

- MS-SMB2 sections 3.3.5.4 (signing) and 3.3.5.5, 3.3.5.2.11 (encryption), as
  cited by the go-filesystems/smb source; not re-read for this release, the
  behaviour is asserted by the tests with a real SMB client.
- go-fileshare/automount, go-filesystems/smb and go-filesystems/exfat,
  go-volumes/interface.

## License

See `LICENSE`.
