package dist

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"time"

	"github.com/blechschmidt/pallium/internal/sysutil"
)

// Download is a file on the internet whose content is known in advance.
type Download struct {
	URL    string
	SHA256 string
}

// Name returns the name of the file in a directory with downloads. The checksum in it distinguishes files that have the same name,
// such as different versions.
func (d Download) Name() string { return d.SHA256[:12] + "-" + path.Base(d.URL) }

// errPermanent marks errors of a download that a retry does not solve.
var errPermanent = errors.New("permanent error")

const downloadAttempts = 5

// Fetch returns the path of the downloaded file in a directory, which several processes can use at the same time. The file is
// downloaded only once, and it never gets this path if its checksum is wrong.
func (d Download) Fetch(ctx context.Context, directory string, logf func(format string, args ...any)) (string, error) {
	target := filepath.Join(directory, d.Name())
	if _, err := os.Stat(target); err == nil {
		return target, nil
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", err
	}
	waiting := time.AfterFunc(3*time.Second, func() {
		logf("Another process is downloading %s. Waiting for it.", path.Base(d.URL))
	})
	lock, err := sysutil.OpenLocked(ctx, target+".lock")
	waiting.Stop()
	if err != nil {
		return "", err
	}
	defer lock.Close()
	if _, err := os.Stat(target); err == nil {
		return target, nil
	}

	logf("Downloading %s", d.URL)
	partial := target + ".partial"
	for attempt := 1; ; attempt++ {
		err := downloadOnce(ctx, d, partial)
		if err == nil {
			return target, os.Rename(partial, target)
		}
		if attempt == downloadAttempts || ctx.Err() != nil || errors.Is(err, errPermanent) {
			return "", fmt.Errorf("download %s: %w", d.URL, err)
		}
		logf("Download failed, trying again: %v", err)
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(time.Duration(attempt) * 2 * time.Second):
		}
	}
}

// downloadOnce downloads the rest of a partial file and verifies its checksum.
func downloadOnce(ctx context.Context, d Download, partial string) error {
	f, err := os.OpenFile(partial, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	offset, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}

	// A server that stops sending must not block the download forever.
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stalled := time.AfterFunc(stallTimeout, func() { cancel(errors.New("the server has stopped sending")) })
	defer stalled.Stop()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.URL, nil)
	if err != nil {
		return err
	}
	if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusPartialContent && offset > 0:
	case resp.StatusCode == http.StatusOK:
		// The server does not support resuming, or this is the first attempt.
		if err := restart(f); err != nil {
			return err
		}
	case resp.StatusCode == http.StatusRequestedRangeNotSatisfiable:
		// The partial file is complete or too long. Its checksum shows which of the two applies.
	case resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests:
		return fmt.Errorf("%w: %s", errPermanent, resp.Status)
	default:
		return errors.New(resp.Status)
	}
	if resp.StatusCode < 300 {
		progress := writerFunc(func(p []byte) (int, error) {
			stalled.Reset(stallTimeout)
			return len(p), nil
		})
		if _, err := io.Copy(io.MultiWriter(f, progress), resp.Body); err != nil {
			if cause := context.Cause(ctx); cause != nil {
				err = cause
			}
			return err
		}
	}

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return err
	}
	if sum := hex.EncodeToString(hash.Sum(nil)); sum != d.SHA256 {
		err := fmt.Errorf("the SHA-256 checksum is %s instead of %s", sum, d.SHA256)
		if offset == 0 {
			err = fmt.Errorf("%w: %w", errPermanent, err)
		}
		// If the download was resumed, the next attempt starts from the beginning.
		return errors.Join(err, restart(f))
	}
	return nil
}

// stallTimeout is how long a server may send nothing during a download.
const stallTimeout = 30 * time.Second

// restart empties a file.
func restart(f *os.File) error {
	if err := f.Truncate(0); err != nil {
		return err
	}
	_, err := f.Seek(0, io.SeekStart)
	return err
}

// writerFunc is a function that implements io.Writer.
type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
