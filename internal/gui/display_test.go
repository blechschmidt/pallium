package gui

import "testing"

func TestParseDisplay(t *testing.T) {
	for text, want := range map[string]struct {
		display
		socket string // empty if programs connect through TCP
		text   string // if it is not the original one
	}{
		":0":                         {display{number: 0}, "/tmp/.X11-unix/X0", ""},
		":10.1":                      {display{number: 10, screen: 1}, "/tmp/.X11-unix/X10", ""},
		":1.0":                       {display{number: 1}, "/tmp/.X11-unix/X1", ":1"},
		":123456":                    {display{number: 123456}, "/tmp/.X11-unix/X123456", ""},
		"unix:2":                     {display{number: 2}, "/tmp/.X11-unix/X2", ":2"},
		"unix/:3":                    {display{number: 3}, "/tmp/.X11-unix/X3", ":3"},
		"unix/somehost:4":            {display{number: 4}, "/tmp/.X11-unix/X4", ":4"},
		"local/somehost:4.0":         {display{number: 4}, "/tmp/.X11-unix/X4", ":4"},
		"localhost:10.0":             {display{host: "localhost", number: 10}, "", "localhost:10"},
		"tcp/:5":                     {display{host: "localhost", number: 5}, "", "localhost:5"},
		"tcp/x.example.org:5":        {display{host: "x.example.org", number: 5}, "", "x.example.org:5"},
		"192.0.2.1:0":                {display{host: "192.0.2.1"}, "", ""},
		"2001:db8::1:7":              {display{host: "2001:db8::1", number: 7}, "", "[2001:db8::1]:7"},
		"[2001:db8::1]:7.2":          {display{host: "2001:db8::1", number: 7, screen: 2}, "", ""},
		"host:59535":                 {display{host: "host", number: 59535}, "", ""}, // the last port
		"/run/user/1/x11.sock":       {display{path: "/run/user/1/x11.sock"}, "/run/user/1/x11.sock", ""},
		"unix:/run/user/1/x11.sock":  {display{path: "/run/user/1/x11.sock"}, "/run/user/1/x11.sock", "/run/user/1/x11.sock"},
		"/private/launch/x.quartz:0": {display{path: "/private/launch/x.quartz:0"}, "/private/launch/x.quartz:0", ""},
	} {
		got, err := parseDisplay(text)
		if err != nil || got != want.display {
			t.Errorf("%s: got %+v (%v), want %+v", text, got, err, want.display)
			continue
		}
		if want.text == "" {
			want.text = text
		}
		if got.String() != want.text {
			t.Errorf("%s: got the text %s, want %s", text, got, want.text)
		}
		if got.isLocal() != (want.socket != "") || got.isLocal() && got.socket() != want.socket {
			t.Errorf("%s: got the socket %s (local: %v), want %s", text, got.socket(), got.isLocal(), want.socket)
		}
	}
	for _, text := range []string{"", "0", "host", ":", ":x", ":0.x", ":0.", ":-1", ":0.-1", ":99999999999", "host:59536", "wayland-0", ":0:"} {
		if got, err := parseDisplay(text); err == nil {
			t.Errorf("%q: got %+v, want an error", text, got)
		}
	}
}
