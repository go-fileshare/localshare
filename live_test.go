package localshare

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	exfat "github.com/go-filesystems/exfat"
	volume "github.com/go-volumes/interface"
)

// TestLive serves temporary exFAT images through volume.File and mounts them
// in this machine's file manager, with no dialog, several at once (macOS names
// them /Volumes/<name>, <name>-1, <name>-2). It writes a file through each
// mount, stops every share, and reads the file back from the image. It mounts
// volumes on this machine, so it runs only when asked:
//
//	LOCALSHARE_LIVE=1 go test -count=1 -run TestLive -v .
func TestLive(t *testing.T) {
	if os.Getenv("LOCALSHARE_LIVE") == "" {
		t.Skip("set LOCALSHARE_LIVE=1 to mount real shares")
	}
	const n = 3
	files := make([]*os.File, n)
	shares := make([]*Share, n)
	payload := bytes.Repeat([]byte("localshare live "), 4096) // 64 KiB
	for i := range files {
		files[i] = newImage(t, true)
		o := Options{Name: "localshare-live", Mount: true, Every: 50 * time.Millisecond}
		start := time.Now()
		s, err := ServeDevice(context.Background(), volume.File(files[i]), o)
		if err != nil {
			t.Fatalf("share %d: %v", i, err)
		}
		shares[i] = s
		t.Logf("share %d: %s as %s mounted at %s in %v", i, s.URL(), s.User(), s.MountPath(), time.Since(start).Round(time.Millisecond))
		if s.MountPath() == "" {
			t.Fatalf("share %d: not mounted", i)
		}
	}
	for i, s := range shares {
		if err := os.WriteFile(filepath.Join(s.MountPath(), "hello.bin"), payload, 0o644); err != nil {
			t.Fatalf("share %d: write through the mount: %v", i, err)
		}
		if got, err := os.ReadFile(filepath.Join(s.MountPath(), "hello.bin")); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("share %d: read back %d bytes: %v", i, len(got), err)
		}
	}
	for i, s := range shares {
		start := time.Now()
		if err := s.Stop(); err != nil {
			t.Fatalf("share %d: stop: %v", i, err)
		}
		t.Logf("share %d: stopped in %v", i, time.Since(start).Round(time.Millisecond))
	}
	for i, f := range files {
		fsys, err := exfat.OpenReader(f, imageSize)
		if err != nil {
			t.Fatalf("image %d: %v", i, err)
		}
		got, err := fsys.ReadFile("/hello.bin")
		fsys.Close()
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("image %d: the file is not in the image (%d bytes): %v", i, len(got), err)
		}
	}
}
