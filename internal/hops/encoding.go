package hops

import (
	"encoding/json"
	"fmt"
	"reflect"
)

// encodedHop is a hop as JSON for another process of pallium. The format has nothing to do with that of profiles.
type encodedHop struct {
	Type    string
	Options json.RawMessage
}

// Marshal converts a chain to JSON for another process of pallium, which can restore it with [Unmarshal]. It fails if the
// result would differ from the chain, for example because a text is not valid UTF-8.
func Marshal(chain []Hop) ([]byte, error) {
	encoded := make([]encodedHop, len(chain))
	for i, hop := range chain {
		options, err := json.Marshal(hop)
		if err != nil {
			return nil, fmt.Errorf("cannot encode hop %d: %w", i, err)
		}
		encoded[i] = encodedHop{Type: hop.Type(), Options: options}
	}
	data, err := json.Marshal(encoded)
	if err != nil {
		return nil, err
	}
	decoded, err := Unmarshal(data)
	if err != nil {
		return nil, err
	}
	for i, hop := range chain {
		if !reflect.DeepEqual(decoded[i], hop) {
			return nil, fmt.Errorf("cannot encode hop %d, because it contains text that is not valid UTF-8", i)
		}
	}
	return data, nil
}

// Unmarshal restores a chain from the result of [Marshal].
func Unmarshal(data []byte) ([]Hop, error) {
	var encoded []encodedHop
	if err := json.Unmarshal(data, &encoded); err != nil {
		return nil, fmt.Errorf("cannot decode the chain: %w", err)
	}
	chain := make([]Hop, len(encoded))
	for i, hop := range encoded {
		newHop, ok := types[hop.Type]
		if !ok {
			return nil, fmt.Errorf("cannot decode hop %d: unknown type %q", i, hop.Type)
		}
		chain[i] = newHop()
		if err := json.Unmarshal(hop.Options, chain[i]); err != nil {
			return nil, fmt.Errorf("cannot decode hop %d: %w", i, err)
		}
	}
	return chain, nil
}
