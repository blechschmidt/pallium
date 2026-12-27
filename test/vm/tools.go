package vm

import (
	"archive/tar"
	"archive/zip"
	"compress/bzip2"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
)

// tool is a download that contains one or more programs.
type tool struct {
	download
	// files maps the names of files in the archive to names in /usr/local/bin of the guest. If the download is not an
	// archive, the only key is "".
	files map[string]string
	// archive is the name of the whole download in guestDir, if provision.sh has to extract it. Then, there are no files.
	archive string
}

// toolDownloads returns the downloads of the variable tools.
func toolDownloads() []download {
	downloads := make([]download, len(tools))
	for i, t := range tools {
		downloads[i] = t.download
	}
	return downloads
}

// fetchTools downloads the tools and returns their paths in the order of the variable tools.
func (h *Harness) fetchTools(ctx context.Context) ([]string, error) {
	var paths []string
	for _, d := range toolDownloads() {
		p, err := h.fetch(ctx, d)
		if err != nil {
			return nil, err
		}
		paths = append(paths, p)
	}
	return paths, nil
}

// writeTools writes a tar archive with all programs, which can be extracted in the root directory of the guest.
func writeTools(w io.Writer, paths []string) error {
	archive := tar.NewWriter(w)
	for i, t := range tools {
		if err := t.copyFiles(archive, paths[i]); err != nil {
			return fmt.Errorf("%s: %w", path.Base(t.URL), err)
		}
	}
	return archive.Close()
}

// copyFiles copies the files of the tool from the download to the archive.
func (t tool) copyFiles(archive *tar.Writer, download string) error {
	f, err := os.Open(download)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	write := func(name string, mode, size int64, r io.Reader) error {
		if err := archive.WriteHeader(&tar.Header{Name: strings.TrimPrefix(name, "/"), Mode: mode, Size: size}); err != nil {
			return err
		}
		_, err := io.Copy(archive, r)
		return err
	}
	if t.archive != "" {
		return write(path.Join(guestDir, t.archive), 0o644, info.Size(), f)
	}
	missing := make(map[string]bool)
	for name := range t.files {
		missing[name] = true
	}
	add := func(name string, size int64, r io.Reader) error {
		target, wanted := t.files[name]
		if !wanted {
			return nil
		}
		delete(missing, name)
		return write("/usr/local/bin/"+target, 0o755, size, r)
	}
	switch {
	case strings.HasSuffix(t.URL, ".zip"):
		err = eachZipFile(f, info.Size(), add)
	case strings.HasSuffix(t.URL, ".tar.bz2"):
		err = eachTarFile(bzip2.NewReader(f), add)
	default:
		err = add("", info.Size(), f)
	}
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		return fmt.Errorf("files not found: %v", missing)
	}
	return nil
}

func eachZipFile(r io.ReaderAt, size int64, f func(name string, size int64, r io.Reader) error) error {
	archive, err := zip.NewReader(r, size)
	if err != nil {
		return err
	}
	for _, file := range archive.File {
		content, err := file.Open()
		if err != nil {
			return err
		}
		if err := errors.Join(f(file.Name, int64(file.UncompressedSize64), content), content.Close()); err != nil {
			return err
		}
	}
	return nil
}

func eachTarFile(r io.Reader, f func(name string, size int64, r io.Reader) error) error {
	archive := tar.NewReader(r)
	for {
		header, err := archive.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if header.Typeflag == tar.TypeReg {
			if err := f(header.Name, header.Size, archive); err != nil {
				return err
			}
		}
	}
}
