package ipc

import (
	"encoding/base64"
	"errors"
	"syscall"
)

// Bytes is a string that can contain any bytes. JSON supports only valid UTF-8, which arguments, environment variables
// and paths do not have to be.
//
// It is not suitable for the keys of a map, because encoding/json does not call MarshalText for them.
type Bytes string

// MarshalText encodes the string for JSON.
func (b Bytes) MarshalText() ([]byte, error) {
	return base64.StdEncoding.AppendEncode(nil, []byte(b)), nil
}

// UnmarshalText decodes the string from JSON.
func (b *Bytes) UnmarshalText(text []byte) error {
	decoded, err := base64.StdEncoding.DecodeString(string(text))
	*b = Bytes(decoded)
	return err
}

// Convert converts between slices of Bytes and other strings.
func Convert[To, From ~string](from []From) []To {
	if from == nil {
		return nil
	}
	to := make([]To, len(from))
	for i, s := range from {
		to[i] = To(s)
	}
	return to
}

// Error is an error from another process. It keeps the message and, if there is one, the error number.
type Error struct {
	Message string
	Number  syscall.Errno `json:",omitempty"`
}

// NewError converts an error to a type that can be sent. The result is nil if there is no error.
func NewError(err error) *Error {
	if err == nil {
		return nil
	}
	result := &Error{Message: err.Error()}
	errors.As(err, &result.Number)
	return result
}

// Err returns the error. Its result is nil if e is nil, unlike e itself after a conversion to the type error.
func (e *Error) Err() error {
	if e == nil {
		return nil
	}
	return e
}

func (e *Error) Error() string { return e.Message }

// Unwrap returns the error number, so that errors.Is works as in the other process.
func (e *Error) Unwrap() error {
	if e.Number == 0 {
		return nil
	}
	return e.Number
}
