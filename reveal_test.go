package localshare

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/go-fileshare/automount"
)

func TestRevealPassword(t *testing.T) {
	s, c := serve(t, newImage(t, true), opts())
	var got []byte // the slice the callback was handed
	var inside []byte
	s.RevealPassword(func(pw []byte) {
		got = pw
		inside = bytes.Clone(pw)
	})
	if !bytes.Equal(inside, c.pw) || len(inside) != 32 {
		t.Fatalf("revealed %q, sink got %q", inside, c.pw)
	}
	if !allZero(got) {
		t.Fatal("the copy was not wiped when the callback returned")
	}
	// Scribbling on the copy does not alter the Share's password.
	s.RevealPassword(func(pw []byte) { pw[0] ^= 0xff })
	s.RevealPassword(func(pw []byte) { inside = bytes.Clone(pw) })
	if !bytes.Equal(inside, c.pw) {
		t.Fatal("a callback changed the share's password")
	}
}

func TestRevealPasswordAfterStop(t *testing.T) {
	s, _ := serve(t, newImage(t, true), opts())
	kept := s.pw // the Share's own buffer, to check it is wiped
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	if !allZero(kept) {
		t.Fatal("the share's own copy was not wiped at Stop")
	}
	s.RevealPassword(func([]byte) { t.Fatal("called after Stop") })
}

func TestRevealNotMounted(t *testing.T) {
	s, _ := serve(t, newImage(t, true), opts())
	if err := s.Reveal(); !errors.Is(err, ErrNotMounted) || !errors.Is(err, automount.ErrNotMounted) {
		t.Fatalf("Reveal without a mount: %v", err)
	}
}

func TestRevealMounted(t *testing.T) {
	f := newImage(t, true)
	fm := &fakeMount{}
	withFakeMount(t, fm, nil)
	o := opts()
	o.Mount = true
	s, _ := serve(t, f, o)
	if err := s.Reveal(); err != nil || fm.reveals.Load() != 1 {
		t.Fatalf("Reveal: %v, %d reveals", err, fm.reveals.Load())
	}
	boom := errors.New("no file manager")
	fm.revealErr = boom
	if err := s.Reveal(); !errors.Is(err, boom) {
		t.Fatalf("Reveal did not return the mount's error: %v", err)
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	fm.revealErr = nil
	if err := s.Reveal(); !errors.Is(err, ErrNotMounted) || fm.reveals.Load() != 2 {
		t.Fatalf("Reveal after Stop: %v (%d reveals: it must not reach the mount)", err, fm.reveals.Load())
	}
}

// Stop waits for a running callback: the password is never wiped under it.
func TestRevealPasswordConcurrentStop(t *testing.T) {
	s, c := serve(t, newImage(t, true), opts())
	in, release := make(chan struct{}), make(chan struct{})
	var seen []byte
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.RevealPassword(func(pw []byte) {
			close(in)
			<-release
			seen = bytes.Clone(pw)
		})
	}()
	<-in
	stopped := make(chan error, 1)
	go func() { stopped <- s.Stop() }()
	select {
	case <-stopped:
		t.Fatal("Stop returned while a callback held the password")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	wg.Wait()
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(seen, c.pw) {
		t.Fatal("the callback saw a wiped password")
	}
}

// Many revealers racing a Stop: run with -race.
func TestRevealRaceStop(t *testing.T) {
	f := newImage(t, true)
	fm := &fakeMount{}
	withFakeMount(t, fm, nil)
	o := opts()
	o.Mount = true
	s, _ := serve(t, f, o)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				s.RevealPassword(func(pw []byte) {
					if len(pw) != 32 {
						t.Error("a callback saw a partial password")
					}
				})
				_ = s.Reveal()
			}
		}()
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
}
