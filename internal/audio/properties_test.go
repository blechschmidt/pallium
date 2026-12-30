package audio

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"testing"
)

func encodeString(text string) []byte { return append([]byte{typeString}, text+"\x00"...) }

// encodeProperties returns a list of properties. The arguments are names and values, which usually end with a null byte.
func encodeProperties(properties ...string) []byte {
	list := []byte{typeProperties}
	for property := range slices.Chunk(properties, 2) {
		data := []byte(property[1] + "\x00")
		list = slices.Concat(list, encodeString(property[0]), encodeNumber(uint32(len(data))), encodeBytes(data))
	}
	return append(list, typeNoString)
}

// otherValues contains a value of each type that is not a list. Their content looks like that of others.
var otherValues = [][]byte{
	encodeNumber('P'), encodeString("P"), {typeNoString}, {typeByte, 'P'}, []byte("RPPPPPPPP"), []byte("rPPPPPPPP"), []byte("UPPPPPPPP"), []byte("TPPPPPPPP"),
	{typeTrue}, {typeFalse}, []byte("VPPPP"), []byte("v\x02PPPPPPPP"), []byte("m\x03PPP"), []byte("m\x00"), []byte("aPPPPPP"), encodeBytes([]byte("PPP")), encodeBytes(nil),
}

func TestFilterProperties(t *testing.T) {
	format := func(properties ...string) []byte {
		return slices.Concat([]byte{typeFormat, typeByte, 1}, encodeProperties(properties...))
	}
	others := slices.Concat(otherValues...)
	for name, test := range map[string]struct{ content, want []byte }{
		"nothing":         {nil, nil},
		"other values":    {others, others},
		"permitted":       {encodeProperties("application.name", "player", "media.role", "music"), encodeProperties("application.name", "player", "media.role", "music")},
		"nothing remains": {encodeProperties("filter.want", "echo-cancel"), encodeProperties()},
		"mixed": {
			slices.Concat(others, encodeProperties("filter.apply", "x", "media.name", "a", "Media.name", "b", "media.name.x", "c", "media.class", "d", "window.x", "5", "", "e"), others),
			slices.Concat(others, encodeProperties("media.name", "a", "window.x", "5"), others),
		},
		"formats": {
			slices.Concat(format("format.rate", "44100", "audio.rate", "1"), format(), others), slices.Concat(format("format.rate", "44100"), format(), others),
		},
	} {
		if got, err := filterProperties(test.content); err != nil || !bytes.Equal(got, test.want) {
			t.Errorf("%s: got %q (%v), want %q", name, got, err, test.want)
		}
	}

	// A command can only end after a complete value.
	var command []byte
	ends := map[int]bool{0: true}
	for _, value := range append(slices.Clone(otherValues), encodeProperties("media.name", "a", "filter.want", "b")) {
		command = append(command, value...)
		ends[len(command)] = true
	}
	for end := range len(command) + 1 {
		if got, err := filterProperties(command[:end]); (err == nil) != ends[end] {
			t.Errorf("%d of %d bytes: got %q (%v)", end, len(command), got, err)
		}
	}

	property := slices.Concat([]byte{typeProperties}, encodeString("media.name"))
	for name, content := range map[string][]byte{
		"unknown type":          {'?'},
		"huge size":             []byte("x\xff\xff\xff\xffdata"),
		"property without name": slices.Concat([]byte{typeProperties}, encodeNumber(1), encodeNumber(1), encodeBytes([]byte("a")), []byte{typeNoString}),
		"property without size": slices.Concat(property, encodeBytes([]byte("a")), []byte{typeNoString}),
		"other size":            slices.Concat(property, encodeNumber(2), encodeBytes([]byte("a")), []byte{typeNoString}),
		"other type":            slices.Concat(property, encodeNumber(0), encodeNumber(0), []byte{typeNoString}),
	} {
		if got, err := filterProperties(content); err == nil {
			t.Errorf("%s: got %q without an error", name, got)
		}
	}
}

func FuzzFilterProperties(f *testing.F) {
	f.Add(slices.Concat(append(slices.Clone(otherValues), encodeProperties("media.name", "a", "filter.apply", "b"))...))
	f.Add(slices.Concat([]byte{typeFormat, typeByte, 1}, encodeProperties("format.rate", "1", "x", "y"), encodeNumber(1)))
	f.Fuzz(func(t *testing.T, content []byte) {
		original := bytes.Clone(content)
		got, err := filterProperties(content)
		if !bytes.Equal(content, original) {
			t.Fatal("the original content has changed")
		}
		if err != nil {
			return
		}
		if again, err := filterProperties(got); err != nil || !bytes.Equal(again, got) {
			t.Errorf("filtering %q again results in %q (%v)", got, again, err)
		}
		for _, name := range propertiesOf(t, got) {
			if !slices.Contains(permittedProperties, name) {
				t.Errorf("%q still contains the property %q", got, name)
			}
		}
	})
}

// propertiesOf returns the names of all properties in a valid command.
func propertiesOf(t *testing.T, content []byte) (names []string) {
	t.Helper()
	for inList := false; len(content) > 0; {
		value, rest, err := cutValue(content)
		if err != nil {
			t.Fatal(err)
		}
		content = rest
		switch {
		case value[0] == typeProperties:
			inList = true
		case inList && value[0] == typeNoString:
			inList = false
		case inList && value[0] == typeString:
			names = append(names, strings.TrimSuffix(string(value[1:]), "\x00"))
		}
	}
	return names
}

// This is what the daemon gets if a program sets such properties.
func TestProxyProperties(t *testing.T) {
	d := &daemon{serve: echo}
	conn := connectTo(t, d, server{owner: currentUser})
	logIn(t, conn, d, 35, make([]byte, cookieSize))
	const createStream = 3
	stream := func(properties ...string) []byte {
		return newCommand(encodeNumber(createStream), encodeNumber(7), []byte("a\x03\x01\x00\x00\xac\x44"), encodeProperties(properties...), []byte{typeTrue})
	}
	write(t, conn, stream("media.name", "tone", "filter.apply", "ladspa-sink", "filter.apply.ladspa-sink.parameters", "plugin=/tmp/plugin.so"))
	want := stream("media.name", "tone")
	if length := binary.BigEndian.Uint32(want); int(length) != len(want)-headerSize {
		t.Fatalf("the test contains the length %d", length)
	}
	expect(t, conn, want)
	sound := soundFrame(100) // The next frame begins at the right place.
	write(t, conn, sound)
	expect(t, conn, sound)
}
