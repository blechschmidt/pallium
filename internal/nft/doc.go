// Package nft configures address translation, packet filters and packet marks through the netlink interface of
// nftables. It does not need the program nft.
//
// There are two kinds of objects. A [Table] belongs to pallium alone. It is loaded and deleted as a whole, so there is
// never a moment in which only some of its rules apply. A [SharedChain] belongs to other programs, such as iptables.
// Pallium only adds a chain of its own to its table, and a rule that jumps to this chain.
//
// A [Table] is for both IP versions. Address translation in such a table requires Linux 5.2 or later.
//
// All functions apply to the network namespace of the calling thread. Use netns.Namespace.Do for the namespaces of a
// session.
package nft
