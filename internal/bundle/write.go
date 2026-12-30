package bundle

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"debug/elf"
	"fmt"
	"io"
)

// File is a file of a program.
type File struct {
	// Name is the path of the file, which starts with the name of the program. Tor, for example, consists of the files "tor/tor" and
	// "tor/lib/libssl.so.3", among others.
	Name    string
	Content []byte
}

// Write creates the archive with the programs. The same files always result in the same archive.
//
// The comment of a file is the path of its interpreter, which is the dynamic linker. Without it, a program cannot start.
func Write(w io.Writer, files []File) error {
	archive := zip.NewWriter(w)
	archive.RegisterCompressor(zip.Deflate, func(w io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(w, flate.BestCompression)
	})
	for _, file := range files {
		interpreter, err := interpreterOf(file.Content)
		if err != nil {
			return fmt.Errorf("%s: %w", file.Name, err)
		}
		entry, err := archive.CreateHeader(&zip.FileHeader{Name: file.Name, Comment: interpreter, Method: zip.Deflate})
		if err != nil {
			return err
		}
		if _, err := entry.Write(file.Content); err != nil {
			return err
		}
	}
	return archive.Close()
}

// interpreterOf returns the path of the interpreter of a program. It is empty if the file does not need any.
func interpreterOf(content []byte) (string, error) {
	if !bytes.HasPrefix(content, []byte(elf.ELFMAG)) {
		return "", nil // It only contains data.
	}
	program, err := elf.NewFile(bytes.NewReader(content))
	if err != nil {
		return "", err
	}
	for _, segment := range program.Progs {
		if segment.Type == elf.PT_INTERP {
			path, err := io.ReadAll(segment.Open())
			return string(bytes.TrimRight(path, "\x00")), err
		}
	}
	return "", nil
}
