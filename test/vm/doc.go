// Package vm manages the disposable virtual machines in which privileged tests and tests that route all traffic run.
//
// It needs neither root privileges nor hardware virtualization. If QEMU is not installed, it is downloaded from the
// package archive of the distribution. Everything that the package creates is in one cache directory. See
// test/README.md for how to use it.
package vm
