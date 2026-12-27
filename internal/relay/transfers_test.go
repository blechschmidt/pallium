package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// startTransfer passes data on from the first result to the second one. Its connections are the last results.
func startTransfer(t *testing.T, transfers *Transfers) (sender, receiver *net.TCPConn, from, to *TCP) {
	t.Helper()
	sender, a := connect(t)
	receiver, b := connect(t)
	from, to = newStream(t, a), newStream(t, b)
	go transfers.Begin().Run(from, to)
	return sender, receiver, from, to
}

// TestTransfers checks that nothing gets lost if the current process ends as soon as all transfers are complete.
func TestTransfers(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789"), 1<<20) // more than what the kernel keeps
	transfers := &Transfers{}
	sender, receiver, from, to := startTransfer(t, transfers)
	go func() {
		sender.Write(data)
		sender.Close()
	}()
	result := make(chan bool, 1)
	received := make([]byte, 0, len(data)+1)
	for buffer := make([]byte, 64<<10); !from.Ended(); {
		n, err := receiver.Read(buffer)
		received = append(received, buffer[:n]...)
		if err == io.EOF { // The sender has not ended the stream before the receiver had everything.
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	go func() {
		result <- transfers.Complete(t.Context())
		from.Close() // like the kernel at the end of the process
		to.Close()
	}()
	rest, err := io.ReadAll(receiver)
	if received = append(received, rest...); err != nil || !bytes.Equal(received, data) {
		t.Errorf("got %d of %d bytes (%v)", len(received), len(data), err)
	}
	if !<-result {
		t.Error("The transfer is not complete.")
	}
}

// TestTransfersWait checks for which transfers Complete waits.
func TestTransfersWait(t *testing.T) {
	defer func(original time.Duration) { completionPatience = original }(completionPatience)
	completionPatience = 300 * time.Millisecond
	expectSince := func(t *testing.T, start time.Time, transfers *Transfers, want bool, wantWaiting time.Duration) {
		t.Helper()
		if got := transfers.Complete(t.Context()); got != want {
			t.Errorf("got the result %v, want %v", got, want)
		}
		if waited := time.Since(start); waited < wantWaiting || waited > wantWaiting+testTimeout/2 {
			t.Errorf("The function has waited for %v, want %v.", waited, wantWaiting)
		}
	}
	expect := func(t *testing.T, transfers *Transfers, want bool, wantWaiting time.Duration) {
		t.Helper()
		expectSince(t, time.Now(), transfers, want, wantWaiting)
	}
	t.Run("none", func(t *testing.T) { expect(t, &Transfers{}, true, 0) })
	t.Run("being established", func(t *testing.T) {
		transfers := &Transfers{}
		transfer := transfers.Begin()
		expect(t, transfers, true, attemptPatience)
		transfer.End()
		transfer.End()
		expect(t, transfers, true, 0)
	})
	t.Run("just established", func(t *testing.T) {
		// The data has already arrived, but the current process does not know about the connection yet.
		transfers := &Transfers{}
		transfer := transfers.Begin()
		sender, a := connect(t)
		receiver, b := connect(t)
		from, to := newStream(t, a), newStream(t, b)
		data := []byte("the last data")
		sender.Write(data)
		sender.Close()
		waitFor(t, from.Ended)
		const delay = attemptPatience / 4
		start := time.Now()
		time.AfterFunc(delay, func() { transfer.Run(from, to) })
		expectSince(t, start, transfers, true, delay)
		from.Close() // the end of the process
		to.Close()
		if got, err := io.ReadAll(receiver); err != nil || !bytes.Equal(got, data) {
			t.Errorf("got %q and the error %v", got, err)
		}
	})
	t.Run("not ended", func(t *testing.T) {
		transfers := &Transfers{}
		sender, receiver, _, _ := startTransfer(t, transfers)
		sender.Write([]byte("x"))
		io.ReadFull(receiver, make([]byte, 1))
		receiver.CloseWrite() // The other direction does not count.
		expect(t, transfers, true, 0)
	})
	t.Run("no receiver", func(t *testing.T) {
		for _, end := range []func(*net.TCPConn){func(sender *net.TCPConn) { sender.CloseWrite() }, reset} {
			transfers := &Transfers{}
			sender, receiver, from, to := startTransfer(t, transfers)
			to.conn.SetWriteBuffer(16 << 10)
			receiver.SetReadBuffer(16 << 10)
			if _, err := sender.Write(make([]byte, 100<<10)); err != nil { // This fits only into all buffers together.
				t.Fatal(err)
			}
			waitFor(t, newStream(t, sender).Delivered)
			end(sender)
			waitFor(t, from.Ended)
			expect(t, transfers, false, completionPatience)
			from.Close()
			to.Close()
			if _, err := io.Copy(io.Discard, receiver); !errors.Is(err, syscall.ECONNRESET) {
				t.Errorf("The incomplete data ends with %v, want a reset.", err)
			}
		}
	})
	t.Run("new clients", func(t *testing.T) {
		// A receiver does not get more time because other clients try to connect again and again.
		transfers := &Transfers{}
		sender, receiver, from, to := startTransfer(t, transfers)
		to.conn.SetWriteBuffer(16 << 10)
		receiver.SetReadBuffer(16 << 10)
		sender.Write(make([]byte, 100<<10))
		waitFor(t, newStream(t, sender).Delivered)
		sender.Close()
		waitFor(t, from.Ended)
		var clients sync.WaitGroup
		defer clients.Wait()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		clients.Go(func() {
			for ctx.Err() == nil {
				attempt := transfers.Begin()
				time.Sleep(completionPatience / 10)
				attempt.End()
				time.Sleep(completionPatience / 10)
			}
		})
		expect(t, transfers, false, completionPatience)
	})
	t.Run("slow receiver", func(t *testing.T) {
		transfers := &Transfers{}
		sender, a := connect(t)
		// With the large packets of the loopback interface, the kernel would wait longer and longer before it sends the next
		// one to a slow receiver.
		receiver, b := connectWith(t, func(_, _ string, conn syscall.RawConn) error {
			var optionErr error
			err := conn.Control(func(fd uintptr) {
				optionErr = errors.Join(
					unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, 1400),
					unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, 32<<10),
					unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, 32<<10),
				)
			})
			return errors.Join(err, optionErr)
		})
		from, to := newStream(t, a), newStream(t, b)
		const size = 300 << 10
		from.conn.SetReadBuffer(size) // The kernel doubles this.
		if _, err := sender.Write(make([]byte, size)); err != nil {
			t.Fatal(err)
		}
		sender.CloseWrite()
		waitFor(t, from.Ended)
		go transfers.Begin().Run(from, to)
		var pause atomic.Int64
		pause.Store(int64(completionPatience / 10))
		result := make(chan int, 1)
		go func() {
			total := 0
			for buffer := make([]byte, 8<<10); ; time.Sleep(time.Duration(pause.Load())) {
				n, err := receiver.Read(buffer)
				total += n
				if err != nil {
					result <- total
					return
				}
			}
		}()
		expect(t, transfers, true, 2*completionPatience)
		pause.Store(0)
		if got := <-result; got != size {
			t.Errorf("The receiver has got %d of %d bytes.", got, size)
		}
	})
	t.Run("end of the context", func(t *testing.T) {
		transfers := &Transfers{}
		transfers.Begin()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		start := time.Now()
		if transfers.Complete(ctx) {
			t.Error("The function has ignored a transfer.")
		}
		if waited := time.Since(start); waited >= completionPatience {
			t.Errorf("The function has waited for %v.", waited)
		}
	})
}
