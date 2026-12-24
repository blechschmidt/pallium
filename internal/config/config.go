// Package config locates, parses and validates profiles and determines the directories that pallium uses.
package config

import (
	"errors"

	"github.com/blechschmidt/pallium/internal/jsonconf"
)

// Config describes the network, the sandbox and the command of a session. The zero value corresponds to the empty
// profile {}. The same applies to all types that it contains: the zero value of an optional field stands for its
// default.
type Config struct {
	Network Network
	Sandbox Sandbox
	Run     Run
}

// readConfig reads a whole profile.
func readConfig(v jsonconf.Value) (Config, error) {
	var config Config
	if bridge, ok := v.Get("bridge"); ok {
		return config, bridge.At.Errorf("this property must be inside the object %q, as network.bridge", "network")
	}
	err := v.Object(jsonconf.Properties{
		"network": jsonconf.Set(&config.Network, readNetwork),
		"sandbox": jsonconf.Set(&config.Sandbox, readSandbox),
		"run":     jsonconf.Set(&config.Run, readRun),
		"chain": func(chain jsonconf.Value) error { // a short form of network.chain
			if _, ok := v.Get("network"); ok {
				return chain.At.Errorf("cannot be combined with the property %q; use network.chain instead", "network")
			}
			return jsonconf.Set(&config.Network.Chain, readChain)(chain)
		},
	})
	return config, err
}

// complete returns a copy in which optional fields have their defaults, or an error if a field is invalid.
func (c Config) complete(at jsonconf.Location) (Config, error) {
	var networkErr, sandboxErr, runErr error
	c.Network, networkErr = c.Network.complete(at.Property("network"))
	c.Sandbox, sandboxErr = c.Sandbox.complete(at.Property("sandbox"))
	c.Run, runErr = c.Run.complete(at.Property("run"))
	return c, errors.Join(networkErr, sandboxErr, runErr)
}
