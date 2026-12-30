package audio

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"slices"
)

// The other types of values in a command, see tagstruct.h of PulseAudio.
const (
	typeString     = 't' // ends with a null byte
	typeNoString   = 'N'
	typeByte       = 'B'
	typeLong       = 'R' // The following three have 64 bits.
	typeSigned     = 'r'
	typeDuration   = 'U'
	typeTime       = 'T' // two numbers
	typeTrue       = '1'
	typeFalse      = '0'
	typeVolume     = 'V' // a number
	typeVolumes    = 'v' // the number of channels, and a number for each of them
	typeChannels   = 'm' // the number of channels, and a byte for each of them
	typeSamples    = 'a' // two bytes and a number
	typeFormat     = 'f' // The next two values belong to it: a byte and properties.
	typeProperties = 'P' // The next values are name, size and content of each property. After the last one, there is typeNoString.
)

// permittedProperties are those by which a program describes itself, its sound, its windows and formats, see proplist.h of PulseAudio.
//
// Other ones are not only a description. They make modules of the daemon load further ones, or plugins from any file, with arguments
// of the program. In PipeWire, every property can be a setting of the stream.
var permittedProperties = []string{
	"application.icon", "application.icon_name", "application.id", "application.language", "application.name", "application.process.binary",
	"application.process.host", "application.process.id", "application.process.machine_id", "application.process.session_id",
	"application.process.user", "application.version",
	"event.description", "event.id", "event.mouse.button", "event.mouse.hpos", "event.mouse.vpos", "event.mouse.x", "event.mouse.y",
	"format.channel_map", "format.channels", "format.rate", "format.sample_format",
	"media.artist", "media.copyright", "media.filename", "media.icon", "media.icon_name", "media.language", "media.name", "media.role",
	"media.software", "media.title",
	"window.desktop", "window.height", "window.hpos", "window.icon", "window.icon_name", "window.id", "window.name", "window.vpos",
	"window.width", "window.x", "window.x11.display", "window.x11.monitor", "window.x11.screen", "window.x11.xid", "window.y",
}

// filterProperties returns the content of a command without the properties that programs must not set.
func filterProperties(content []byte) ([]byte, error) {
	result := make([]byte, 0, len(content))
	for len(content) > 0 {
		value, rest, err := cutValue(content)
		if err != nil {
			return nil, err
		}
		result, content = append(result, value...), rest
		if value[0] == typeProperties {
			if result, content, err = filterList(result, content); err != nil {
				return nil, err
			}
		}
	}
	return result, nil
}

// filterList appends the permitted properties of a list to the result. It returns the new one, and what follows the list.
func filterList(result, content []byte) (_, following []byte, err error) {
	for {
		name, rest, err := cutValue(content)
		if err != nil {
			return nil, nil, err
		}
		switch name[0] {
		case typeNoString:
			return append(result, name...), rest, nil
		case typeString:
		default:
			return nil, nil, errors.New("a property does not have a name")
		}
		size, rest, err := parseNumber(rest)
		if err != nil {
			return nil, nil, err
		}
		data, rest, err := cutValue(rest)
		if err != nil {
			return nil, nil, err
		}
		if data[0] != typeBytes || uint64(len(data)-numberSize) != uint64(size) {
			return nil, nil, errors.New("a property has another size than announced")
		}
		if name := string(name[1 : len(name)-1]); slices.Contains(permittedProperties, name) {
			result = append(result, content[:len(content)-len(rest)]...)
		} else {
			slog.Debug("the program must not use this property of PulseAudio", "property", name)
		}
		content = rest
	}
}

// errIncomplete is the reason if the content of a command ends in the middle of a value.
var errIncomplete = errors.New("a command is incomplete")

// cutValue splits the content of a command after the first value. If a value consists of others, this is only its type.
func cutValue(content []byte) (value, rest []byte, err error) {
	if len(content) == 0 {
		return nil, nil, errIncomplete
	}
	channels := 0
	if len(content) > 1 { // Otherwise, a value with channels is incomplete anyway.
		channels = int(content[1])
	}
	size := 1
	switch content[0] {
	case typeNoString, typeTrue, typeFalse, typeFormat, typeProperties:
	case typeByte:
		size += 1
	case typeNumber, typeVolume:
		size += 4
	case typeLong, typeSigned, typeDuration, typeTime:
		size += 8
	case typeSamples:
		size += 2 + 4
	case typeChannels:
		size += 1 + channels
	case typeVolumes:
		size += 1 + 4*channels
	case typeString:
		end := bytes.IndexByte(content, 0)
		if end < 0 {
			return nil, nil, errIncomplete
		}
		size = end + 1
	case typeBytes:
		if size += 4; len(content) >= size {
			size += int(min(binary.BigEndian.Uint32(content[1:]), maxCommand)) // A command cannot contain more.
		}
	default:
		return nil, nil, fmt.Errorf("a command contains a value of the unknown type %q", content[0])
	}
	if size > len(content) {
		return nil, nil, errIncomplete
	}
	return content[:size], content[size:], nil
}
