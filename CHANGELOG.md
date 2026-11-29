# Changelog

All notable changes to this module. Versions follow semver; below v1, a
breaking change raises the MINOR.

## v0.2.0

- `(*Share).Reveal() error`: opens the mounted share in the file manager
  through go-fileshare/automount v0.2.0 `Mounted.Reveal` (argv only, no
  shell). `ErrNotMounted` (the automount one) when `Options.Mount` was false
  or after `Stop`.
- `(*Share).RevealPassword(func([]byte))`: hands a copy of the password to the
  callback and wipes it when the callback returns, for a "show password"
  button without a Go string the package keeps. The Share's own copy is wiped
  at `Stop` (which waits for a running callback); the callback is not called
  after `Stop`.
- automount v0.2.0.

## v0.1.1

- go-filesystems/exfat v0.8.0: a client FLUSH now reaches the
  `volume.Borrowed`'s `Sync`; a test asserts it (it fails on exfat v0.7.1).
  `Commit` stays on the `Every` tick.

## v0.1.0

First release: the generic half of `go-theca/theca`'s `share` package (theca
v0.3.0 to v0.33.1: share as a library, `--mount`, a random account per share,
signing and encryption policy, several shares mounted at once), extracted so
that any program holding a disk image or an unlocked encrypted container can
show it in the file manager.

- `ServeDevice(ctx, volume.Borrowed, Options)` and `Serve(ctx, filesystem,
  Options)`: SMB over loopback by default, on any address with `Network`
  (signing AND encryption required), mounted with no dialog by
  go-fileshare/automount with `Mount`.
- A random account name and a random 24-byte password per share. The password
  is held as bytes, handed once to the `Credential` sink, given to the SMB
  server only as its NT hash, and wiped when `Serve` returns. There is no
  password accessor.
- An ordered `Stop`: unmount (its own 30 s budget, on a live context), then
  server close, then filesystem close. The device is never closed: a
  `volume.Borrowed` has no `Close`.
- A commit hook the owner supplies (`Commit`, every `Every`); a failing commit
  ends the share.
- `CheckAddr`, the loopback-only address policy, fuzzed.
- A live test (`LOCALSHARE_LIVE=1`) that serves temporary exFAT images through
  `volume.File` and mounts three at once on the machine it runs on.
