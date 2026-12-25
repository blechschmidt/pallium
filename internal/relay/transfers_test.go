package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
)

// startTransfer passes data on from the first result to the second one. Its connections are the last results.
func startTransfer(t *testing.T, transfers *Transfers) (sender, receiver *net.TCPConn, from, to *TCP) {
	t.Helper()
	sender, a := connect(t)
	receiver, b := connect(t)
	from, to = newStream(t, a), newStream(t, b)
	transfer := transfers.Begin()
	go transfer.Run(from, to)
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
		if err != nil {
			t.Fatal(err)
		}
		received = append(received, buffer[:n]...)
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
	expect := func(t *testing.T, transfers *Transfers, want bool, wantWaiting time.Duration) {
		t.Helper()
		start := time.Now()
		if got := transfers.Complete(t.Context()); got != want {
			t.Errorf("got the result %v, want %v", got, want)
		}
		if waited := time.Since(start); waited < wantWaiting || waited > wantWaiting+testTimeout/2 {
			t.Errorf("The function has waited for %v, want %v.", waited, wantWaiting)
		}
	}
	t.Run("none", func(t *testing.T) { expect(t, &Transfers{}, true, 0) })
	t.Run("being established", func(t *testing.T) {
		transfers := &Transfers{}
		transfer := transfers.Begin()
		expect(t, transfers, false, completionPatience)
		transfer.End()
		transfer.End()
		expect(t, transfers, true, 0)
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
		transfers := &Transfers{}
		sender, receiver, from, to := startTransfer(t, transfers)
		to.conn.SetWriteBuffer(16 << 10)
		receiver.SetReadBuffer(16 << 10)
		if _, err := sender.Write(make([]byte, 100<<10)); err != nil { // This fits only into all buffers together.
			t.Fatal(err)
		}
		sender.CloseWrite()
		waitFor(t, from.Ended)
		expect(t, transfers, false, completionPatience)
		from.Close()
		to.Close()
		if _, err := io.Copy(io.Discard, receiver); !errors.Is(err, syscall.ECONNRESET) {
			t.Errorf("The incomplete data ends with %v, want a reset.", err)
		}
	})
	t.Run("end of the context", func(t *testing.T) {
		transfers := &Transfers{}
		transfers.Begin()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if transfers.Complete(ctx) {
			t.Error("The function has ignored a transfer.")
		}
	})
}
