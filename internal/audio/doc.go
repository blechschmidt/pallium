// Package audio lets the programs of a session use the PulseAudio daemon of the calling user.
//
// The programs do not get access to the socket of the daemon. Instead, they connect to a proxy in the supervisor, which works for
// every user, and which only passes on what is necessary for sound. This also works with PipeWire, which provides the same protocol.
package audio
