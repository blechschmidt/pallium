package gui

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

const (
	// socketDirectory contains the sockets of the X servers of a computer.
	socketDirectory = "/tmp/.X11-unix"
	// firstPort is the TCP port of the X server with the number 0.
	firstPort = 6000
)

// display is the address of an X server.
type display struct {
	// host is the name of the computer if programs connect to the server through TCP. Otherwise, it is empty.
	host string
	// path is that of the Unix socket if it is not the usual one, which depends on the number.
	path string
	// number is the number of the server on its computer.
	number int
	// screen is the screen that programs use by default. Most servers have only the one with the number 0.
	screen int
}

// parseDisplay parses the value of the environment variable DISPLAY, which has the format [protocol/][host]:number[.screen]. It can
// also be the path of a socket.
func parseDisplay(text string) (display, error) {
	invalid := fmt.Errorf("the environment variable DISPLAY contains %q, which is not the address of an X server", text)
	if path := strings.TrimPrefix(text, "unix:"); strings.HasPrefix(path, "/") {
		return display{path: path}, nil
	}
	protocol, address, found := strings.Cut(text, "/")
	if !found {
		protocol, address = "", text
	}
	colon := strings.LastIndexByte(address, ':')
	if colon < 0 {
		return display{}, invalid
	}
	number, screen, hasScreen := strings.Cut(address[colon+1:], ".")
	if !hasScreen {
		screen = "0"
	}
	d := display{host: strings.Trim(address[:colon], "[]")}
	for _, part := range []struct {
		text  string
		value *int
	}{{number, &d.number}, {screen, &d.screen}} {
		value, err := strconv.ParseUint(part.text, 10, 31)
		if err != nil {
			return display{}, invalid
		}
		*part.value = int(value)
	}
	switch {
	case protocol == "unix" || protocol == "local" || protocol == "" && (d.host == "" || d.host == "unix"):
		d.host = ""
	case d.host == "":
		d.host = "localhost"
	}
	if d.host != "" && d.number > math.MaxUint16-firstPort {
		return display{}, invalid
	}
	return d, nil
}

// isLocal says whether the server has a Unix socket on this computer.
func (d display) isLocal() bool { return d.host == "" }

// socket returns the path of the socket of a local server.
func (d display) socket() string {
	if d.path != "" {
		return d.path
	}
	return socketPath(d.number)
}

// socketPath returns the path where programs look for the socket of the server with the given number.
func socketPath(number int) string { return socketDirectory + "/X" + strconv.Itoa(number) }

// String returns the address in the format of the environment variable DISPLAY.
func (d display) String() string {
	if d.path != "" {
		return d.path
	}
	text := d.host + ":" + strconv.Itoa(d.number)
	if strings.Contains(d.host, ":") {
		text = "[" + d.host + "]:" + strconv.Itoa(d.number)
	}
	if d.screen != 0 {
		text += "." + strconv.Itoa(d.screen)
	}
	return text
}
