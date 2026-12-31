# Architecture

This document describes the processes, namespaces, mounts and network links of the Go version of pallium: who creates
them, who may use them, and who removes them. Read it before you change `internal/session`, `internal/netns`,
`internal/sandbox`, `internal/gui`, `internal/audio`, `internal/network`, `internal/tunnel`, `internal/netstack`,
`internal/slirp`, `internal/forward`, `internal/transfer`, `internal/supervisor`, `internal/terminal` or
`internal/sysutil`, or if you want to run something in the namespaces of a session.

- [Processes](#processes)
- [Why pallium starts itself again](#why-pallium-starts-itself-again)
- [Creating namespaces](#creating-namespaces)
- [Building a session](#building-a-session)
- [Files of a session](#files-of-a-session)
- [User and group IDs](#user-and-group-ids)
- [Running programs](#running-programs)
- [Access from other processes](#access-from-other-processes)
- [Copying files from and to a sandbox](#copying-files-from-and-to-a-sandbox)
- [Network namespaces and threads](#network-namespaces-and-threads)
- [Links between namespaces](#links-between-namespaces)
- [Network of the host](#network-of-the-host)
- [Bridge](#bridge)
- [Network stack in user space](#network-stack-in-user-space)
- [Tunnels](#tunnels)
- [DNS](#dns)
- [Port forwarding](#port-forwarding)
- [Services of the host](#services-of-the-host)
- [Mounts](#mounts)
- [Sandbox](#sandbox)
- [gVisor](#gvisor)
- [Windows and sound](#windows-and-sound)
- [Terminal and signals](#terminal-and-signals)
- [Cleanup](#cleanup)
- [Trust boundaries](#trust-boundaries)
- [External programs](#external-programs)
- [Packages](#packages)
- [Rules for new code](#rules-for-new-code)

## Processes

```
pallium run …                    front end      identity and terminal of the user
└─ pallium internal …            supervisor     one per session, builds and removes everything
   ├─ pallium internal netstack  network stack  uses the network of the host, only without root privileges
   ├─ pallium internal init      init           PID 1 in the namespaces of the first hop
   │  └─ openvpn …               program
   ├─ pallium internal netstack  network stack  sends the traffic of the next hop to a proxy
   └─ pallium internal init      init           PID 1 in the namespaces of the next hop
      └─ firefox …               program        the command of the user
```

| Process | Namespaces | Task |
|---|---|---|
| Front end | those of the host | Reads the configuration, starts the supervisor, passes on input, output and signals, returns the exit status |
| Supervisor | those of the host. Without root privileges, it has a user namespace of its own | Creates the namespaces, connects them, starts the helpers, answers requests to join the session, forwards ports, cleans up |
| Network stack | those of the supervisor. For a proxy, the network namespace of the hop | [Connects the first hop with the host](#network-stack-in-user-space) if the kernel cannot do so, or [a hop with its proxy](#tunnels) |
| Init process | a set of its own: network, mount, PID, IPC and UTS. Without root privileges, also user | Sets up the mounts, starts programs, collects ended processes. Its end is the end of its namespaces |
| Program | those of its init process. Without root privileges, usually one more user namespace | |
| Xpra | a set of its own for its server, those of the host for its client | Provides [an X server for the session](#nested-x-server), only with the property `gui` |

A set of namespaces belongs to a hop, or to the programs of the user. The supervisor does everything between two sets,
such as connecting them with a pair of virtual network interfaces.

The supervisor is separate from the front end for two reasons: it can clean up when the front end has been killed, and
only a new process can become root in a user namespace while the front end keeps the identity of the user. With root
privileges, no user namespace is needed, but the processes are the same. There is only one code path.

## Why pallium starts itself again

A process with a single thread can fork and call `unshare` and `setns` in the child. A Go program cannot do that:

- It always has several threads. The kernel refuses `unshare(CLONE_NEWUSER)` and `setns` to a user namespace in a
  process with several threads, and `setns` to a mount namespace if the threads share their working directory, which
  they do by default.
- A fork copies only the calling thread. The Go runtime does not work in the child, which may therefore do nothing but
  call `execve`.

That is why every new role is a new process. `internal/reexec` starts `/proc/self/exe` with the hidden command
`pallium internal <name>`. The Go standard library passes the flags for new namespaces to `clone` and writes the maps of
the user IDs before the program starts, so that all threads of the new process are in the right namespaces from the
beginning. `/proc/self/exe` is the running program even if its file has been replaced in the meantime.

Configuration does not go through arguments or environment variables, which other processes could read, but through a
pair of connected sockets. The new process has its end as file descriptor 3.

The Go standard library cannot *join* namespaces in this way, and pallium does not use C code. Therefore, no process
ever joins a user, mount or PID namespace. [The init process starts the programs](#running-programs) instead.

## Creating namespaces

Front end and supervisor:

1. The front end creates a socket pair and starts the supervisor in a new session (`setsid`), so that signals from the
   terminal do not reach it. Without root privileges, the supervisor also gets a new user namespace.
2. The front end sends the configuration. It includes everything that depends on the identity of the user, because the
   supervisor sees itself as root.
3. The supervisor builds the session, and answers `ready` or an error. If there is an error, it cleans up first, so that
   nothing is left when the user reads the message.
4. The connection stays open. When the front end closes it, or ends for any reason, the supervisor ends the session.

Supervisor and init process:

1. The supervisor creates a socket pair and starts the init process with the flags for all new namespaces.
2. It sends the configuration: mounts, host name, files in `/etc` and the directory for the changes to `/etc`.
3. The init process [prepares the namespaces](#mounts) from the inside, activates the loopback interface, and answers
   `ready` or an error.
4. The supervisor opens the network namespace through `/proc/<pid>/ns/net` and configures it from the outside.
5. The connection stays open. The supervisor uses it for further mounts and changes to `/etc`. When the supervisor
   closes it, or ends for any reason, the init process [ends all programs](#cleanup) and then itself. The namespaces and
   their network interfaces disappear with the last process.

The namespaces thus persist exactly as long as the init process. pallium does not mount them to files as `ip netns`
does, because such mounts would remain after a crash.

The sets of an unprivileged session are siblings, which all belong to the user namespace of the supervisor:

```
user namespace of the host
└─ user namespace of the supervisor        UID 0 = the user, controls all sets
   ├─ user namespace of the first hop      UID 0 = the user, controls only its own set
   └─ user namespace of the next hop
      └─ user namespace of a program       real UID of the user, no privileges
```

A program that runs as root in one set therefore has no power over the other sets.

If the system does not allow the namespaces, the error message names the kernel parameter that prevents them:
`kernel.unprivileged_userns_clone`, `kernel.apparmor_restrict_unprivileged_userns` or one of the limits
`user.max_*_namespaces`.

## Profiles

`config.Load` turns a file into a `config.Config` in three steps:

1. `jsonconf.Decode` or `jsonconf.DecodeYAML` turns the document into a tree of values. The extension of the file
   decides which of them does this, or the first character of the document if there is no extension that pallium knows.
2. Each type of the configuration has a function that reads the values for its fields. These functions do not know the
   format. Unknown properties and values of the wrong type are errors, whose message contains the location of the value,
   such as `network.chain[0].address`.
3. The method `complete` of each type checks the values and sets the defaults. This also happens if the configuration is
   from a Go program.

The parser for YAML is the library `go.yaml.in/yaml/v4`. pallium uses only the nodes that it finds, because its
conversion into Go types accepts more than JSON can express. `yamlConverter` replaces aliases and the key `<<`. It
rejects what would be ambiguous, and properties without a value: `password: #1234` would mean that there is no password,
and `bridge:` that there is no bridge. No error contains a value of the profile, because that could be a password. This
is why some messages of the library are replaced.

## Building a session

The supervisor builds a session in this order. If a step fails, it removes everything that the previous ones have
created.

1. It creates the [directory of the session](#files-of-a-session) and the socket `control`.
2. If the profile requires it, it starts the [X server and the proxy for sound](#windows-and-sound).
3. For each hop of the chain, it creates a set of namespaces and connects it with the previous one. The first one is
   connected with the host: with root privileges [by the kernel](#network-of-the-host), and otherwise by a [network
   stack in user space](#network-stack-in-user-space). After that, it starts the [tunnel](#tunnels) of the hop, which
   can already use the previous ones.
4. As soon as the last set exists, it opens the [forwarded ports](#port-forwarding), and connects the set with the host
   in the opposite direction if the profile contains a [bridge](#bridge).
5. With the property `gvisor`, it starts [gVisor](#gvisor) in the last set.
6. It writes the file `state` and answers `ready`. From then on, other processes can use the session.

The programs of the user run in the last set. If they shared it with a hop, they could interfere with it, for example
with its routes. That is why the session adds a hop of the type `dummy` to the chain, which does nothing. This is not
necessary if the chain already ends with one, unless that one has the property `dns`.

The function `checkSupport` rejects every property that the session cannot fulfill. Ignoring one with only a warning
would be dangerous, because the user relies on it.

The supervisor ends the session as soon as one of its sets or an indispensable helper, such as the network stack in user
space, ends unexpectedly.

If the front end asks for it, the supervisor records the packets of every link, at both ends, in files for tcpdump and
Wireshark. `internal/capture` receives them through a packet socket in the namespace of the interface. A network stack
in user space has no such interface.

## Files of a session

The runtime directory contains the state of all sessions of a user. It is `/run/pallium` for root. For other users, it
is the directory `pallium` in `$XDG_RUNTIME_DIR` or in `/run/user/<uid>`, or else `/dev/shm/pallium-<uid>`. Only its
owner can write to it.

```
/run/pallium/
├─ sessions.lock                      locked while a directory of a session is created, removed or examined
├─ network.lock, network-<ID>.json    see "Network of the host"
├─ x11-<ID>-<user ID>                 see "Direct access"
└─ profile_pm<hash>/                  one per profile. The hash is that of its location, such as file:///etc/…/tor.json
   └─ session_<index>/                one per session
      ├─ lock                         locked as long as the supervisor runs
      ├─ pid                          process ID of the supervisor
      ├─ control                      socket of the supervisor
      ├─ state                        process IDs and namespaces of all hops, as JSON
      ├─ gui/, audio/                 see "Windows and sound"
      └─ netns/etc/<index>/           changes to /etc in the set with this index
```

- **Index:** A session gets the first index that no other session of the profile uses. The supervisor chooses it while
  it holds the lock `sessions.lock`, so that sessions can start at the same time.
- **Does a session still run?** Only the file `lock` answers this question. The kernel removes the lock when the
  supervisor ends, for whatever reason. A process ID could already belong to another process. If the supervisor was
  killed, its files remain until the user starts the next session of any profile. All commands ignore them.
- **State:** The file `state` exists as soon as the session is ready. Nobody ever sees it incomplete, because it is
  written with another name first. Scripts can use it, too. For example, `jq '.chain[-1].netns.pid' state` prints the
  process ID of the init process in the last set. It also contains the user as whom the programs of the user run
  (`account`) and their access to the desktop (`desktop`), so that `exec` and `shell` do the same as `run`, even if the
  profile has changed in the meantime.
- **Changes to `/etc`:** Other users of the host have access to the directory of a session with root privileges, because
  programs in the session can belong to them. Every file in it therefore has a mode (`netns.File`). If a program of a hop
  needs a changed copy of its configuration file, only root can read it, since such files can contain passwords and keys.
- **Profiles in the profile directory:** Their sessions belong to the name of the profile and not to the file, which can
  be `tor.yml`, `tor.yaml` or `tor.json`. The hash is always that of the location with the extension `.json`, see
  `config.Dirs.SharedLocation`. All commands therefore find a session even if somebody has converted the file since its
  start, or if a former version of pallium, which only knew this extension, has started it. The file `state` contains
  the location of the file that the session has really used.
- **Profiles without a file**, such as those on the command line, have a random location. No other process can find
  their sessions by the profile, but they appear in the output of `pallium debug`.

## User and group IDs

Without root privileges, a user may map only one ID to a user namespace, which is their own. pallium maps it to 0,
because mounts and network settings require root. Most programs should see the user's real IDs, however. For them, the
init process creates one more user namespace that maps the IDs back. Such a program has no capabilities, neither in this
namespace nor outside of it.

| Session | A program as root | A program as the user |
|---|---|---|
| without root privileges | Starts in the user namespace of the set | Starts in a nested user namespace: real ID → 0 |
| with root privileges | Starts as root of the host | `setgroups`, `setgid` and `setuid` before the start |

A [virtual user](#sandbox) has the ID of the real one. Only the names and the home directory are different. With root
privileges, a profile can select another user of the system with the property `user`. `sandbox.FindAccount` determines
this user before the session starts, because `/etc/passwd` can be different in it.

`security.IsRoot` returns true in a user namespace. Only the front end may call it.

## Running programs

Every program has a connection to the init process that starts it. The supervisor and the front end use the same
messages:

| Direction | Message | Content |
|---|---|---|
| → init | `program` | Arguments, environment, working directory, umask, user, size of the terminal. File descriptors for standard input, output and error, and further files |
| ← init | `started` or `error` | Process ID, the working directory and, if requested, the terminal |
| → init | `signal` | A signal for the process group of the program |
| ← init | `exited` | Exit status |

- A message consists of its length and a JSON object. File descriptors are attached to it with `SCM_RIGHTS`.
- The program is the leader of a new session and process group. It starts with the default behavior for all signals.
- If the connection is closed before the program has ended, the init process ends the process group: first with
  `SIGTERM`, and after two seconds with `SIGKILL`. A client that has crashed does not leave its program behind.
- The init process looks up the program in the `PATH` of the program, because it sees the same files.
- The client can permit another working directory (`OptionalDir`). If the desired one does not exist in the set, the
  program starts in the root directory, and the client learns about it. This is necessary for the current directory of
  the user, which is often not available in a [sandbox](#sandbox).
- The init process collects all ended processes in its PID namespace, including those whose parents have ended. For
  this, it calls `wait4` for any child, even while it starts a program. Another program can delay this start, for
  example with a lease on the file, and the ends of all others must still be reported. Such a start keeps one of the
  threads busy that execute Go code. That is why the init process has at least 16 of them, and always more than starts
  at the same time. Go would also have to stop all threads to collect garbage, so this only happens between two starts,
  or if the process needs more than 64 MiB. A program can also end before the init process knows its ID, so it remembers
  the unknown processes that it collects meanwhile.
- Programs cannot end the init process with `kill`. With `sigqueue`, however, they can send it a signal such as
  `SIGSEGV` that looks like a fault of the init process itself to the Go runtime. The session then ends together with
  all of its programs. A program of the same user could also end all others directly.
- The restrictions in the configuration of the set apply to every program in it, whoever starts it, see
  [Sandbox](#sandbox).

## Access from other processes

Other processes, such as `pallium exec`, use a session through the socket `control` in its directory. Only the user can
access it. A connection carries a single request:

| Request | Sent by | Answer |
|---|---|---|
| `start` | `exec`, `shell` and `run` | None. The connection now leads to the init process of the set with the given index, and the client starts a program with the messages from the previous section |
| `open root` | `cp` and `mv` | A file descriptor for the root directory of the set |
| `stop` | `stop` | None. The session begins to end. The client waits for the lock of the session, which the supervisor releases at the very end |

Together with the request, the client sends a file descriptor for its own PID namespace. The supervisor checks that the
client has the same user and the same PID namespace as itself. Programs in a set are in another PID namespace. Without
root privileges on the host, they cannot get a file descriptor for that of the host. So they cannot leave their set in
this way, even if they can access the socket.

The owner of a session can also use other tools, for example
`nsenter --target <pid of an init process> --user --net --mount`.

The front end that has started a session uses the socket as well: `pallium run` starts its command in the same way as
`pallium exec`. The end of its command is the end of the session, whatever else is still running in it.

## Copying files from and to a sandbox

`pallium cp` and `pallium mv` get the root directory of the last set from the supervisor. The programs in the sandbox
control everything below it. They can replace a directory by a symbolic link at any time, even between two system calls
of pallium. Checking a path before its use is therefore not enough. `internal/transfer` does the following instead:

- The kernel resolves every path in a sandbox relative to its root directory (`openat2` with `RESOLVE_IN_ROOT`). Links
  and `..` cannot lead out of it. This requires Linux 5.6.
- Below a directory, everything is opened and created relative to the file descriptor of the directory, without
  following links.
- pallium never waits when it opens a file, and it rejects devices, sockets and named pipes in a sandbox. Otherwise, a
  program could make it hang.
- If root has started the session, but its programs run as another user, a separate thread with the permissions of this
  user finds, creates and deletes the files in the sandbox (`Location.Access`). A sandbox usually contains files of the
  host, such as `/usr`. A program could otherwise create a link to one of them, and thus make root overwrite it, or copy
  its content to a place where others can read it.
- Copies on the host belong to whoever runs pallium, and those in a sandbox to the user with whose permissions they have
  been created. They get the permissions of the original, but never the bits that change the user or group of a program.
  Otherwise, a program from a sandbox could run as root on the host.

A sandbox and the host have different mounts, so the kernel refuses to move a file from one to the other, even if both
see the same file system. `pallium mv` copies the file with a temporary name, renames the copy, and deletes the original
only then. If something fails before that, the original remains, and the copy does not.

## Network namespaces and threads

Network namespaces are the exception: every thread can have its own. The supervisor uses this to configure interfaces,
addresses, routes and firewall rules, and to open sockets in the namespaces of the hops.

`Namespace.Do` runs a function on a separate thread in the network namespace of a set. The thread never returns to the
Go scheduler. It ends together with the function, because it cannot always go back: switching to the network namespace
of the host requires privileges in the user namespace of the host, which the supervisor of an unprivileged session does
not have.

- A socket belongs to the namespace in which it was created and can be used on every thread. `Do` only has to create it.
- A goroutine that is started in the function runs on another thread, and thus in the network namespace of the host. The
  same applies to functions that start goroutines, such as `net.Dial` with a host name.
- Files in `/proc/sys/net` belong to the namespace of the thread that opens them.
- The main thread of a Go program never ends. `Do` does not use it, because it would keep the namespace alive. The init
  process does not start programs on it either: `/proc/<pid>/root`, through which `pallium cp` finds the files of a
  sandbox, belongs to this thread, and not to the one that has moved to the namespace of `runsc`.

## Links between namespaces

A link is a pair of virtual network interfaces (veth). It leads from an inner namespace to an outer one, which is its
gateway. The bridge is a link, too, but there the host is the inner namespace:

```
            link                       link
host ─────────────────── first set ─────────────── last set
 │   outer        inner            outer     inner    │
 │ inner                                        outer │
 └────────────────────── bridge ──────────────────────┘
```

- **Addresses:** A link has a network for each IP version, with 28 bits for IPv4 and 64 bits for IPv6. The outer end has
  the first address, and the inner end the second one. A `network.Pool` chooses the networks from the private ones and
  avoids those for which the host has an address or a route. Other networks that a session needs have to be passed to
  `NewPool`, for example those in the configuration file of a VPN (`tunnel.Reserved`). If no private network is left,
  because a VPN is responsible for all of them, the links use networks that are reserved for benchmarks.
- **Forwarding:** The outer namespace forwards the packets of the inner one and replaces the sender by its own address.
  Connections in the opposite direction are not possible.
- **Kill switch:** The packets of the next set may leave a set only through the interface that its hop provides, see
  [Tunnels](#tunnels). While the hop does not work, they are rejected instead of leaving through the previous link. A
  `network.Filter` can contain exceptions.
- **Loopback:** The outer namespace drops all packets to 127.0.0.0/8 on their arrival, see
  [Services of the host](#services-of-the-host).
- **Order:** The firewall rules exist before the interface, so there is never any traffic without them.
- **Size of packets:** The links use the usual MTU of 1500 bytes. It is 65520 bytes for all links of a session with a
  network stack in user space. Their packets never leave the computer, and larger ones are faster, because a program
  needs about the same time for each packet.
- **IPv6:** The sets have a default route for IPv6 only if the host has one. Programs would otherwise try IPv6 first and
  wait for an error. Addresses can be used immediately, because the kernel does not look for duplicates. An interface
  without an IPv6 network has no IPv6 address at all.
- **Hardware addresses:** pallium creates its interfaces with random addresses instead of leaving the choice to the
  kernel. Otherwise, udev would replace them a moment later on systems with systemd. If the other end of the link
  already knew the old address by then, its packets would be lost for several seconds.

## Network of the host

With root privileges, the first set is connected with the host, which has to forward its packets. Everything that a
session changes on the host goes through `network.Host`:

| Change | When |
|---|---|
| A link to the first set. By default, the interface has a name such as `pallium0` | always |
| An nftables table `pallium-<interface>` with the rules for this link | always |
| A chain `pallium.<interface>` in the table `filter` of iptables, and a jump to it from the chain `FORWARD` | if `FORWARD` exists |
| The kernel parameters for IP forwarding | if forwarding was disabled |
| The policy `drop` for the chain `FORWARD`, so that the host does not become a router for other computers | if pallium has enabled forwarding |
| Routing rules and a routing table. They have the protocol number 112 | for `outbound_interface` and the routes of a bridge |
| Another link, and an Ethernet bridge | for a bridge |

- **Cleanup:** Everything that belongs to a session contains the name of one of its interfaces. The kernel removes the
  interface together with the namespace at its other end, even if the supervisor has been killed. Whatever refers to an
  interface that does not exist any more is therefore left over from an earlier session. Each session looks for this at
  its beginning and at its end, and removes it. As the kernel needs a moment for the removal, a session waits for it if
  it is the only one.
- **Shared state:** Some values cannot be found out later, such as the original value of a kernel parameter. Before a
  session changes one, it writes the original values to the file `network-<ID of the network namespace>.json` in the
  runtime directory. Every session holds a shared lock on this file. Whoever can get an exclusive lock is alone and
  restores the original values: normally the last session at its end, and after a crash the next one at its beginning. A
  second file, `network.lock`, is locked during every change.
- **Forwarding:** When forwarding is enabled, the kernel also changes other settings: for IPv4, the acceptance of
  redirects and the large receive offload of the interfaces, for IPv6, the behavior of every single interface. For
  example, an interface would ignore router advertisements and lose its default route. pallium sets the parameters of
  the individual interfaces back at once. The kernel still forwards packets, because only the global one matters for
  this.
- **Other programs:** If there are more firewall rules for forwarded packets at the end than at the beginning, another
  program needs forwarding by now, for example Docker. Forwarding stays enabled in this case, and the policy remains,
  too.

Every firewall can drop a packet, no matter what the others say. pallium cooperates with iptables as described above. If
another one drops the packets of the first link, such as firewalld, iptables-legacy or custom nftables rules, it needs a
rule that accepts them.

## Bridge

A bridge lets programs of the host and other machines use a session. The user can send all traffic through it with the
routes `0.0.0.0/0` and `::/0`. If these were ordinary default routes, the packets of the session itself would also take
them and never arrive anywhere. VPN programs avoid this with a separate route to their server. pallium does not know all
servers that its hops use, as in the case of Tor. It distinguishes the packets by their origin instead:

1. The routes through the bridge are in a second routing table.
2. An nftables chain sees all packets of local programs. It marks those that should use the bridge, and the kernel then
   chooses the route again. The mark is the number of the table.
3. A routing rule sends marked packets to the second table.

When a session starts, the chain comes last, and when it ends, the chain disappears first. Otherwise, packets would have
a mark for which there is no route, and would bypass even the bridge of another session.

The packets of the session come from another namespace. The host only forwards them, so they do not pass this chain, and
the main routing table applies. The same is true for other machines that use the host as their router.

The chain does not mark these packets:

| Packets | Reason |
|---|---|
| Those that already have a mark | Another program has its own rules for them. For example, WireGuard marks its packets to keep them out of its tunnel |
| Messages of the neighbor discovery of IPv6 | Other computers in the local network could not find the host otherwise |
| Answers to connections from outside | The computer can still be reached, for example over SSH |
| Those to private and reserved addresses, unless `reserved_bypass` is `false` | The local network can still be reached |

The kernel knows the direction of a connection only if it has tracked connections before the session. For all others, it
is the direction of the first packet that it sees, and thus random. That is why pallium reads the open TCP connections
and the connected UDP sockets from `/proc/net/tcp` and `/proc/net/udp`. A connection comes from outside if there is a
socket that accepts connections to its port. All others get the mark if there is a route for them, no matter what the
kernel believes. The same applies to the first packet of a TCP connection, which is never an answer. Otherwise, another
computer in the local network could send a packet with the address of a server as its sender, and the next connection of
a program to this server would bypass the bridge.

Some more settings are necessary:

- The kernel chooses a route before a packet gets its mark, and gives up if there is none, for example if the host has
  no IPv6 connection. For such packets, there is a second routing rule. It has the lowest priority and applies only to
  local programs.
- The answers arrive on another interface than the main routing table suggests. The reverse path filter of the bridge is
  therefore in its loose mode. On some systems, such as RHEL 9, udev restores the strict mode when the session already
  uses the interface. That is why the answers get the mark, too. A strict filter then looks for their route in the
  second table (`src_valid_mark`). The rule of firewalld for IPv6 does the same.
- A program has chosen its own address for the route in the main table. The host replaces it by that of the bridge.
- The kernel does not calculate checksums for packets that leave through a virtual interface. DHCP clients and virtual
  machines would discard them, because they read the packets directly from the interface. pallium disables this
  optimization at both ends of the bridge.
- An Ethernet bridge (`eth_bridge`) contains the interface of the bridge and other interfaces of the host, for example
  that of a virtual machine. It has the addresses of the host, because the kernel does not receive packets on the
  interfaces that it contains. If one of them had addresses before, they do not work during the session.

With the property `dhcp`, the machines at the bridge get their configuration from pallium. `internal/dhcp` runs in the
supervisor, but its sockets belong to the last set and only receive packets from the bridge.

- **IPv4:** The DHCP server ([RFC 2131](https://www.rfc-editor.org/rfc/rfc2131)) assigns addresses for 12 hours. It does
  not store them. A machine usually gets the same address in the next session nevertheless, because the server derives
  it from the identity of the machine. If the server does not know that a machine has an address, it first asks all
  machines with ARP whether another one uses it, for example since the last session.
- **IPv6:** Router advertisements ([RFC 4861](https://www.rfc-editor.org/rfc/rfc4861)) announce the network, the gateway
  and the DNS servers. The machines choose their addresses themselves. Those that ignore the DNS servers in these
  messages can ask for them over DHCPv6. At the end of the session, the last advertisement says that there is no gateway
  any more.
- **DNS:** The machines get the servers of the last hop. If some of them can only be reached in the set, or if there are
  none, the gateway is the server. `internal/dns` passes the queries on from there. If a server refuses a query, reports
  a failure or does not answer within two seconds, it asks the next one as well.

Limits of the bridge:

- Connections that programs of the host have opened before the session are interrupted if the bridge has a route for
  them. If they continued, they would bypass the hops. This includes connections from outside if their server does not
  accept any others, because they look the same. The opposite is possible, too: if a program uses the same port for its
  own connections and for those from outside, as many peer-to-peer programs do, its open connections continue without
  the bridge.
- Programs can use UDP without connecting their socket. In this case, only the first packet that the kernel sees
  decides. If a program of the host has already exchanged packets with another computer before the session, for example
  in a video call, it can continue to do so without the bridge. The answers of a server on the host can use the bridge
  by mistake. Both end when nobody has sent anything for two minutes. Another computer in the local network can also
  cause this with forged packets if it knows the ports.
- A socket that is bound to a network interface, such as that of `ping -I eth0`, only uses the routes of this interface.
  Its packets bypass the bridge.
- If the bridges of several sessions have a route for the same network, programs use that of the latest session. If this
  session is killed, its rules remain, so the packets bypass the other bridges as well. This ends when another session
  starts or ends, because it removes the rules.
- systemd-networkd removes the routing rules of other programs when it starts, unless its configuration contains
  `ManageForeignRoutingPolicyRules=no`. The traffic of the host then bypasses the bridge.

## Network stack in user space

Without root privileges, pallium cannot connect a set with the host through the kernel, because this would change the
network of the host. The interface of the first set leads to a program instead. This program takes the place of all
other computers: it answers the packets of a connection itself, and exchanges only the data with the real server,
through an ordinary socket of the host. With root privileges, the property `force_slirp` has the same effect. Only a
bridge still changes something on the host then.

```
           first set                       process on the host                other computers
program ── kernel ── previous ═══ TUN ═══ TCP/IP stack ── socket ── kernel ── server
         │◄──────────── first connection ───────────►│    │◄── second connection ──►│
```

`internal/netstack` is this program. It is a part of pallium that runs in a process of its own,
`pallium internal netstack`. The TCP/IP stack is that of [gVisor](https://gvisor.dev/).

- **TCP:** The process connects to the server before it answers the program. The program therefore sees the same as
  without pallium, for example that the server refuses the connection. The directions of a connection can end
  independently of each other. A reset on one side is a reset on the other one, but the data that has arrived before it
  is passed on first. In the meantime, pallium keeps receiving what the other side sends, and discards it. Otherwise, it
  could fill the receive buffer, and some versions of Linux (such as 7.0) then even reject the confirmations. If one side
  has ended its direction regularly, the other one gets all of it, even if the system of the sender has forgotten the
  connection in the meantime and answers with a reset. The only limit is the same as without pallium: if a program has
  closed its connection and the server does not read anything for several minutes, Linux gives up. A program can
  interrupt a connection and use the same port for the next one immediately. The request then waits until gVisor has
  removed the previous connection, because gVisor could refuse it otherwise.
- **End of the session:** The stack confirms the receipt of data before the server has got it. If a program sends
  something and ends immediately, the stack therefore continues until the server has received everything. If the server
  does not read it, the connection is reset. A regular end would tell the server that its data is complete.
- **UDP:** Every socket of a program gets one on the host, which it uses for all destinations. Other computers thus see
  the same address, and can answer from another one if the firewall of the host permits it. Video calls and games need
  this. A socket of the host is closed after five minutes without packets, or 20 seconds after a DNS query.
- **Ping:** Echo requests use the ping sockets of the kernel. They do not require privileges, but the user must be in
  one of the groups of the kernel parameter `net.ipv4.ping_group_range` of the host. Otherwise, the program gets the
  error that a firewall has rejected the packet.
- **Errors:** If the host cannot reach a destination, the program gets the corresponding ICMP message.
- **Other protocols** and multicast do not work.
- **DNS:** The address of the stack is that of the gateway. It has a single service: it passes DNS queries on if all
  name servers of the host can only be reached on the host itself.
- **Outbound interface:** The process binds its sockets to the interface from the property `outbound_interface`. The
  traffic never uses another one.

The process handles packets of untrusted programs. With root privileges, it therefore runs as the user `nobody` and has
no capabilities. The only exception is `CAP_NET_ADMIN` if the profile contains a bridge: the traffic of the stack is
that of a program on the host, so it would [use the bridge](#bridge), and a mark prevents this. Without root privileges,
the process has the identity of the supervisor, because there is no other user in its user namespace.

The property `slirp_backend` selects an external program instead: `slirpnetstack`, `slirp4netns`, or `external` for the
first one of them that is installed. `internal/slirp` starts it. These programs join the namespace of the interface, use
fixed addresses, and consider some addresses as the host. That is why there is a hidden set of namespaces between them
and the first one:

```
first set ── previous ── next ── hidden set ── tap0 ═══ slirp4netns ── socket ── kernel ── server
```

No program runs in the hidden set. Its firewall drops the packets that must not reach the program. For the first set,
the link is the same as every other one.

- **Start:** The program tells pallium through a pipe that it is ready. If it ends before that, its output becomes the
  error message. If it ends later, the session ends as well.
- **End:** The programs would lose data that they have received but not passed on. pallium therefore waits until the
  program has ended its direction of all connections to servers. This includes those that a server has not accepted yet,
  if the program already receives data for them, as slirpnetstack does. If this takes too long, pallium changes the
  sockets of the program so that the kernel resets the connections.
- **DNS:** Each program passes queries on to a server of the host. pallium uses this if the session cannot reach the
  servers of the host, which is also the case if they are in the networks of the program, `10.0.2.0/24` and `fd00::/64`.
  slirp4netns reads the file `resolv.conf` of the host itself, so it needs a server there.

### Decision: an own network stack

The former version in Python required slirpnetstack or slirp4netns for unprivileged sessions. pallium now contains a
network stack, so that nothing has to be installed. The condition was that it supports TCP, UDP, DNS and port forwarding
reliably. Several candidates were compared in a virtual machine (without hardware acceleration, so only the relations
between the values are meaningful):

| | `internal/netstack` | slirpnetstack 1.1.0 | slirp4netns 1.2.1 |
|---|---|---|---|
| 400 connections at the same time | all successful | 28 failed | all successful |
| Refused connection | refused | accepted and then closed | refused |
| UDP socket with several destinations | one external port | one external port for each | one external port |
| UDP answer from another port | yes | no | only with IPv4 |
| ICMP errors | yes | no | yes |
| Largest datagram with IPv6 | 65507 bytes | 65507 bytes | 65472 bytes |
| Download, 122 MiB/s without a stack | 24–29 MiB/s | 30–40 MiB/s | 23–38 MiB/s |
| Memory | 73 MB | 56 MB | 149 MB |
| Installation | none, the executable file of pallium grows from 6.3 to 9.2 MB | often not in the distribution | package of the distribution |

- [gvisor-tap-vsock](https://github.com/containers/gvisor-tap-vsock) 0.9.1 is a Go package on the basis of the same
  stack. It does not forward IPv6 connections, and requires many other modules.
- Using the stack of gVisor directly requires about 1,200 lines of code in `internal/netstack`, and a part of
  `internal/relay`, which port forwarding needs as well. In return, pallium decides what programs can reach, how errors
  look to them, which privileges the process has, and what happens to connections at the end of the session.
- gVisor has no releases for Go programs. `go.mod` refers to a commit of its branch `go`, which contains generated code
  only. After an update, run `TestSlirp` and `TestHostLoopback`.
- The external programs are still supported. They help to find out whether a problem is caused by the stack, and may be
  faster for some applications.

Port forwarding does not depend on this decision, because no stack is involved in it.

## Tunnels

A hop has a set of namespaces, and usually also a tunnel that leads from there to a server. Everything that arrives from
the next set leaves through this tunnel. `internal/tunnel` contains the types of hops. It creates the network interface
of the tunnel and starts the program at its other end. For a proxy, this is another [network
stack](#network-stack-in-user-space):

```
  next set   │                         set of the hop                          │  previous set
             │                                                                 │
program ─────┼── next ── tun0 ═══ network stack ── socket ── previous ─────────┼── next ── tun0 ── … ── proxy
             │        kernel      with a client for the proxy     kernel       │
```

- **Routing:** The set has two routing tables. A routing rule for the interface `next` sends the traffic of the next set
  to the table of the tunnel. The programs of the hop itself use the usual table, so that they can connect to its
  server. Both work at the same time for the same address, for example if a program connects to the proxy itself.
- **Kill switch:** If a hop fails, its interface disappears. Two things make sure that nothing bypasses it: the table of
  the tunnel has an additional route that rejects everything, and the firewall rejects the traffic of the next set that
  would leave through `previous`. If the profile contains the address of the server, as is the case with a proxy, this is
  also the only destination in the usual table. The hop itself can then reach nothing else. With `"kill_switch": false`,
  none of this exists. As soon as the interface has disappeared, the kernel uses the usual table for the next set, too.
- **Networks:** Some VPNs do not lead to the internet. The table of the tunnel then only has routes to their networks,
  and the kill switch rejects everything else. Without a kill switch, the rest uses the usual table, and thus the
  previous hop.
- **IP versions:** If a tunnel leads to the internet with only one of them, nothing bypasses it with the other one, even
  with `"kill_switch": false`. Otherwise, servers would see the address of the user. A program then uses the other
  address of the server. This depends on the state of the tunnel at the start. pallium does not adapt the rules if a VPN
  supports other versions after an interruption.

The network stack for a proxy has some differences to that for the host:

- It runs in the network namespace of the hop, but in none of the other namespaces, so programs in the set cannot see
  it. With root privileges, it is the user `nobody`.
- `internal/proxy` connects to the servers. The program gets the same error as without a proxy, as far as the proxy
  tells the reason.
- With SOCKS 5, every UDP socket of a program has an association with the proxy. If the proxy does not support UDP, the
  program gets the message that this is prohibited, so that it does not wait for an answer.
- If a problem concerns all connections, such as a wrong password, the user gets a message. The next one follows only
  after the proxy has worked again in the meantime.
- The username and the password are part of the configuration, which goes through a socket. They never appear in a
  message.

A profile can select the program tun2socks for the same purpose. It gets its configuration as a file in memory, because
other users could read its arguments. Everything that it writes goes through pallium, which removes the username and the
password. With root privileges, the program may open its network interface, but not create others. In contrast to the
network stack, it does not protect its memory and its files from other programs of the same user. It is therefore not
`nobody`, but gets a user ID that nothing else has, from the range that systemd uses for this purpose. At the end,
pallium waits until the program has nothing left to do.

### WireGuard

The kernel implements WireGuard, so nothing runs in the background. `internal/wireguard` reads the file for `wg-quick`
and sends the settings to the kernel over generic netlink, in several messages if there are many networks. The interface
exists only in the set of the hop. Encrypted packets therefore take the way of the previous hop, without any special
rules for the server. This makes it possible to use the same server twice.

- The routes to the networks in `AllowedIPs` are in the table of the tunnel. If the file does not contain an address for
  an IP version, its networks do not count, because the kernel would not know which source address to use.
- An encrypted packet must not be larger than the link to the previous hop permits, at most 1500 bytes. The MTU of the
  interface is 80 bytes smaller, but at least 1280, which IPv6 requires.
- The kernel only knows addresses, so pallium looks up the names of servers. For the first hop, the host does this,
  because its DNS server may not be available in the session. For all others, the query comes from the set of the hop and
  goes to the DNS servers behind the previous hop. Thus nobody else learns the name. As with other programs, the first
  server decides, because it is possibly the only one that knows the names in a private network. The next one is only
  asked if there is no answer. The search domains of the host are not used.
- Nothing tells whether the server answers. The kernel sends a request when the first packet has to leave, and repeats it
  until there is an answer.

The module `wgctrl` offers the same connection to the kernel, but it has no released versions, and it would add another
module for generic netlink. Our own code for this consists of about 200 lines and uses `mdlayher/netlink`, as the
firewall does.

### Programs with their own network interface

`openvpn` creates the network interface of its tunnel itself. It also sets the addresses and routes, because only the
server knows them. They are in the usual routing table, so the traffic of the next set takes the same way as that of the
hop:

```
program ─────┼── next ── tun0 ═══ openvpn ── previous ──┼── next ── tun0 ── … ── server
```

- **Kill switch:** The firewall rejects the traffic of the next set that would leave through `previous`. This is also the
  way to the server, so programs cannot reach anything else at its address.
- **Networks:** When the tunnel is ready, pallium determines from its addresses and routes which IP versions it supports,
  and whether it leads to the internet.
- **Way to the server:** The routes usually lead everything into the tunnel, including what the client itself sends. If the
  connection is interrupted, many clients keep the interface with its routes. A query for the name of the server would then
  go into a tunnel that does not work, so the client could never connect again. For this reason, the way over `previous` is
  also in a second routing table. Routing rules make the programs of the set use it for packets to their DNS servers, and
  for packets with a mark. The connections of `openvpn` have this mark, so that it can also change to another server. If
  pallium [asks the servers over TCP](#dns) on behalf of the client, its connections have the mark, too.
- **DNS servers of the host:** Many VPN clients start scripts that change the DNS servers of the system. The file
  `/etc/resolv.conf` only belongs to the set, but some of these scripts use a service of the host over D-Bus, or the
  program `resolvconf`. Neither is available in the set.
- **State:** Clients store PID files and their state in `/run`, for example the previous DNS servers. Without root
  privileges, they could not do so, and with them, sessions would disturb each other and the same programs on the host.
  Therefore, the set has its own `/run`. The directories and sockets of the host are still at their places there, because
  a client can need one of its services, for example to read a smart card.

#### OpenVPN

pallium controls `openvpn` through its management interface. This is a Unix socket in a directory that only exists in the
set, and that only root can access. `openvpn` connects to pallium, which only accepts this one connection, so nobody else
can use it. When pallium closes it, or does not exist any more, `openvpn` ends.

- **Start:** `openvpn` waits until pallium tells it to begin. Then it reports its state and the variables that it has for
  scripts. They contain the name of the interface and the DNS servers. Since version 2.7, some servers are only among them
  if there is a script for new interfaces. pallium therefore sets one that does nothing, unless the configuration file
  contains such a script itself or an option that would prevent its execution.
- **Credentials:** `openvpn` asks for them, so they are neither in its arguments nor in a file. If they are missing in the
  profile, pallium asks the [user](#questions-to-the-user). The option `auth-retry` in the configuration file determines
  what `openvpn` does if they are wrong. pallium does not send the same wrong credentials again, because some servers lock
  the account then. After an interruption, there is one further attempt. A server can have forgotten the token that it has
  sent in place of the password, and then rejects the token, but not the password.
- **Interruptions:** `openvpn` connects again on its own. It possibly creates its interface anew. The traffic of the next
  set is rejected until then.
- **Configuration file:** Some options do not work in a session, for example `daemon`, because pallium would not notice the
  end of the program. If the file contains any of them, `openvpn` sees a copy in which these lines are comments. The
  numbers of the lines in its messages remain correct.
- **End:** `openvpn` gets the signal `SIGTERM` before pallium closes the connection. With the option
  `explicit-exit-notify`, it tells the server that it ends, which takes a second or more. Otherwise, the server would
  believe for some time that the client is still there, and could reject a new connection.

#### PPP

`pppd` builds a PPPoE connection over an Ethernet interface of the host. Such a connection only needs to exchange frames
with the server of the provider, so the set gets a macvlan interface: another interface with its own MAC address at the
same line. The host and its own connection keep theirs.

```
program ─────┼── next ── ppp0 ═══ eth1 (macvlan) ──┼── eth1 ── modem ── provider
```

- **Line:** The macvlan interface has the name from the options file, because `pppd` looks for it, even if the profile
  contains another interface. If there is no name in the file, `pppd` gets it as an argument. The interface is private, so
  the host cannot reach it, and it neither uses ARP nor IPv6. Otherwise, it would tell others in the network that it exists.
- **Routes:** The hop does not need the way over the host at all, and `pppd` would refuse to set a default route next to
  another one. Therefore, pallium removes the routes through `previous`. Without the kill switch, they are moved to a
  table that is only used if there is no other route.
- **Options:** Administrators often put `nodefaultroute` into the options file, so that `pppd` does not change the routes
  of the host. In this case, `pppd` in the set sees a copy that contains the opposite. This applies to `/etc/ppp/options`
  and to the file of the provider. If the option is in a file that these include, `pppd` ends with an error.
- **Scripts:** `pppd` starts the scripts in `/etc/ppp`, as it does on the host. They are root in the set. Only their changes
  to the network, `/etc` and `/run` are restricted to the set.
- **State:** `pppd` stores the DNS servers in `/etc/ppp/resolv.conf`, and a database and a PID file with the name of the
  interface in `/run`. The set has its own version of all these files. As the interface `ppp0` can also exist on the
  host, the names would be the same. If `/etc/ppp` is a link with an absolute path or to a place outside of `/etc`, its
  files would be those of the host, so the hop fails.
- **Start:** pallium waits until there is an interface of the type PPP with a default route, which `pppd` sets last.

#### Scripts

A script does the same with any other client. pallium does not know what happens in it, but only looks at the result.

- **Input:** The script gets the standard input of the front end, so that it can ask for a password like any other
  program. The file goes to the supervisor together with the configuration. A new pseudoterminal would not work: it has to
  be closed after the setup, and the kernel then ends the programs that the script has left in the background. The front
  end restores the mode of the terminal if the script does not do so, for example after Ctrl+C. As a background job, the
  script gets no input.
- **Stopping:** The script is not in the session of processes to which the terminal belongs, so Ctrl+Z only stops the
  front end. As the script would then take away what the user types into the shell, the supervisor checks regularly
  whether the front end has been stopped, and stops and continues the script as well.
- **End of the setup:** Programs in the background may still have to set up the network interface when the script has
  ended. As long as there are any, pallium waits until the interface has an address and routes, and until they do not
  change any more. Otherwise, it only looks once.
- **DNS:** The next set gets the content of `/etc/resolv.conf`, including search domains and options. Only the servers that
  it cannot reach are missing, such as those with a loopback address.
- **Failure:** The kernel reports when the network interface disappears. If there is no new one with the same name after
  five seconds, the user gets a message. The kill switch works in the meantime, too.

### Programs that are a proxy

`tor` is a SOCKS proxy, and so is `ssh` with the option `-D`. These hops therefore consist of two parts: the program,
and a network stack that sends the traffic of the next set to it. They use the loopback interface of the set, so that no
other set can reach the program directly:

```
program ─────┼── next ── tun0 ═══ network stack ── lo ── ssh or tor ── previous ──┼── next ── tun0 ── … ── server
```

- **Kill switch:** pallium does not know the addresses of the servers, because the destination of `ssh` can be an alias,
  and `tor` chooses its relays itself. The set needs its default route, and only the firewall and the additional route
  in the table of the tunnel block the traffic of the next set. When the program ends, pallium removes the interface of
  the tunnel and explains the reason.
- **Output:** What the program writes during the start is a part of the error if it fails. Otherwise, the user sees it
  afterwards, or before a [question](#questions-to-the-user). The messages of `tor` appear at once, because its start
  can take a while, and they show the progress. Later, pallium only keeps the last lines, which explain why the program
  has ended.
- **Namespaces:** In contrast to the network stack, the programs run in all namespaces of the set.

The following only applies to `ssh`:

- **User:** It runs as the user who has started pallium, or, with root privileges, as the one in the profile. It finds
  their home directory in the list of users. In both cases, it uses the agent of the user who has started pallium, whose
  environment it has got.
- **Files of root:** Without root privileges, root has no ID in the namespaces, see [User and group
  IDs](#user-and-group-ids). `ssh` refuses to use configuration files if someone other than root or the user could have
  changed them, and does not recognize root there. The front end sees the real owners. It reads the files that only root
  can change, and the set gets copies that belong to the user. `ssh` still refuses all others.
- **Other connections:** `ssh` can use the connection of another process, the so-called master, even one outside of the
  session. The traffic would then bypass the previous hops, so the first arguments of `ssh` prevent this. They have no
  effect on the additional process for a jump host. pallium therefore checks that a program of the hop is really
  connected with another computer, unless it is the first hop and may use any network interface of the host.
- **Background:** If `ssh` goes into the background, the process that pallium has started ends without an error, and the
  hop fails with an explanation.

The following only applies to `tor`:

- **User:** It needs no files of the user. With root privileges, it is the user `nobody`, unless the profile contains
  another one.
- **Control:** pallium asks `tor` whether it can connect to servers, and makes it start again with other relays if this
  takes too long. The connection for this is a pair of sockets that exists before `tor` starts, so there is neither a
  port nor a password that others could use. When pallium closes its end, or does not exist any more, `tor` ends.
- **Files:** `tor` stores its state in a file system in memory that only exists in the namespaces of the set. Whatever
  ends the session, nothing remains of it. The file `/etc/tor/torrc` belongs to the Tor service of the host and has no
  effect.
- **Names in the Tor network:** `.onion` names have no address. `tor` returns one from the network `10.123.0.0/16`, or
  from an IPv6 network that belongs to the session, and knows what it stands for when a program connects to it. No link
  of the session uses these networks. The section [DNS](#dns) describes how the queries reach `tor`.
- **Half-closed connections:** `tor` does not support them. It closes a connection completely as soon as one side has
  sent everything. A program that only waits for the answer after that does not get it, for example `nc -N`.

### Decision: an own client for proxies

The former version in Python required tun2socks for SOCKS, HTTP, SSH and Tor. pallium now uses the network stack that it
already contains:

- tun2socks is a Go program, too, and offers its functions as a package. This package has a single stack for the whole
  process, whose settings are global variables. It would also add several other modules, among them clients for
  protocols that pallium does not support.
- tun2socks accepts every connection of a program before it asks the proxy. Programs would not notice that a server
  cannot be reached. For example, a browser would not try its other address.
- An own client needs about 550 lines of code in `internal/proxy` and 250 in `internal/netstack`.
- The external program is still supported, for the same reasons as those for unprivileged sessions.

## DNS

The property `dns` of a hop is for whoever uses the hop, that is, for the next set. Without it, the next set gets the
servers that the tunnel provides, or none if there are none. A hop of the type `dummy` has no tunnel, so the next set
gets the same servers as the hop itself. This also applies to a VPN without servers if it only leads to some networks
and there is no kill switch. The file `/etc/resolv.conf` of every set contains the result.

**Servers of the host:** The first set gets the servers of the host. If they can only be reached on the host, as is the
case with systemd-resolved, it gets those that systemd-resolved uses itself. If those are not known, a network stack in
user space passes the queries on, and there is a warning in all other cases. If the file `resolv.conf` of the host does
not exist or does not contain any server, programs on the host use the one at `127.0.0.1`. For a session, this is the
same as if the file contained it.

**Changes:** A VPN can get other servers when it connects again. The supervisor then replaces `resolv.conf` in all sets
that use the servers of this hop, except where a program has changed the file: the script of a VPN writes the servers of
its own network into it, for example. If the next hop is a VPN client, the new servers get their routing rules before
this, so that the client can still [find its server](#programs-with-their-own-network-interface) after an interruption.
`openvpn` reports the servers after every connection. For `pppd` and scripts, the supervisor watches the file that they
write (`inotify`). The DHCP server of a [bridge](#bridge) still announces the old ones.

**Name services of the host:** The C library asks services such as systemd-resolved, nscd and Avahi before it reads
`resolv.conf`, if they are installed. They use the network of the host, so names that a program looks up would become
known there. That is why the directories with their sockets are covered in every set. Programs then use `resolv.conf`. A
service can also start later than the session, or start again. systemd then creates its directory or replaces it, which
removes what has covered the old one. The supervisor learns of new directories from the kernel (`inotify`) and covers
them, too.

**TCP:** The property can demand that a server is asked over TCP. pallium does the same with all servers if a tunnel in
the chain does not support UDP. The next set then finds a server of the session in its `resolv.conf`:

```
  next set   │      set of the hop
             │
program ─────┼── next ── supervisor        receives the query over UDP or TCP
             │                  │
   kernel ◄──┼──────────────────┘          asks the server over TCP, from within the next set
      │      │
      └──────┼── next ── tun0 ═══ …        like all other traffic
```

The supervisor has sockets in both sets. It receives the queries only at the interface `next`, but with the address of
`previous`, because the file `resolv.conf` of the next set has to contain the address before there is a link to this
set. It sends the queries from the next set, because the hop itself cannot use its own tunnel. An unused connection to a
server remains open for a few seconds, since every new one would take a multiple of the time of a query. If an answer is
too long for UDP, the program is told to ask again over TCP.

**Tor:** `tor` contains a DNS server that only supports UDP. It listens at the loopback interface of its set. Here, too,
the next set finds a server of the session in its `resolv.conf`, which passes the queries on to `tor`. Some programs ask
other servers than those in this file. As `tor` cannot send packets to them, the firewall redirects all queries over UDP
to the server of the session. If the property `dns` contains other servers, this server asks them over TCP instead of
`tor`.

## Port forwarding

The property `port_forwarding` makes ports of the last set available on the host. The supervisor listens at the address
on the host. For each client, it opens a connection from within the last set, using `Namespace.Do`, and passes the data
on in both directions. This works with every kind of hop, and with and without root privileges.

- The address of the server is seen from the last set. It can be a loopback address, or that of another computer that is
  only reachable through the hops, for example in the network of a VPN.
- The server does not get to know the address of the client. It sees a connection from the last set.
- The ports exist as soon as the session is ready. If the server does not accept a connection, the client gets a reset.
- For UDP, the server sees a separate socket for each client. The answers come from the address that the client has
  used. If a client does not read them, they get lost, so that the other clients do not have to wait.
- If a server has sent an answer and ended, its client still receives everything at the end of the session. All other
  connections are reset.
- The host decides who can use a port. Without root privileges, ports below 1024 are not permitted by default, and a
  port at the address `0.0.0.0` can be reached by other computers.

## Services of the host

Many services only accept connections from the loopback interface, and require no password for that reason. Programs in
a session must not reach them. If they could, the network namespaces would be of little use.

| Destination | Kernel of the host | Network stack in user space |
|---|---|---|
| Loopback addresses of the host | never reachable | never reachable, except for a DNS server in the case described below |
| Other addresses of the host | like from every other computer | like from the host itself |

A network stack in user space is a program on the host. If it connects to an address of the host, the packets use the
loopback interface, and the firewall of the host usually permits them. A session can therefore use services that the
firewall protects from other computers, unless they only listen at a loopback address. The external programs do the
same, and it is useful for a proxy on the same computer. The property `routes` can exclude the addresses of the host.

No route leads from a session to the loopback interface, but that is not enough. Programs that run as root of their set
can send any packet to their gateway. This is what happens to those with an address that means the host itself:

- **Kernel of the host:** It discards packets to 127.0.0.0/8 that arrive on another interface, unless the parameter
  `route_localnet` is set. Some programs for containers set it. That is why the tables of pallium contain the chain
  `arrival`, which drops these packets before anything else. Hops need this, too: their own services, such as a SOCKS
  proxy, are also on the loopback interface, and new network namespaces inherit the parameter. For IPv6, the kernel has
  no such parameter.
- **Network stack in user space:** It uses sockets of the host, for which `0.0.0.0`, `::`, `::ffff:127.0.0.1` and
  `::127.0.0.1` mean the host as well. `netstack.Unavailable` contains all these networks. The stack rejects connections
  to them, and the firewall in the hidden set protects external programs from them.
- **DNS server of the host:** If the host has no other one than that on its loopback interface, a network stack in user
  space lets the session use it. This is the only exception. It can be avoided with the property `dns` of a hop, but
  only for the sets behind it.

`TestHostLoopback` sends such packets as root of a set, with every kind of connection. Everything new that connects
sessions with the host has to be added there.

## Mounts

The init process does the following in its mount namespace:

1. It sets the propagation of all mounts to `slave`. New mounts on the host still appear in the namespace, for example a
   USB drive, but the host does not see those of the namespace.
2. It opens the sources of those mounts that need the files of the host (`Mount.Original`), because the next steps hide
   some of them. For example, the home directory of a virtual user of root is in `/etc/pallium`.
3. It mounts an overlay on `/etc`. The lower layer is the `/etc` of the host. The changes are stored in the directory of
   the session.
4. It replaces the files in `/etc` that the configuration contains, such as `resolv.conf`.
5. It mounts `/proc` for the new PID namespace.
6. It covers the runtime directory of pallium with an empty file system, so that programs cannot see the state of the
   sessions.
7. It opens the sources of all other mounts.
8. It carries out the mounts.

The overlay is the reason that every set has its own `/etc/resolv.conf`. A bind mount of this single file would not be
enough: it disappears when a program on the host replaces the file, as NetworkManager does. On many systems, the file is
a symbolic link to a file outside of `/etc`. pallium always replaces the file instead of writing to it, because with
root privileges, it would otherwise change the file of the host. Without root privileges, the changed files belong to
the user, so programs can change them as well. This affects only their own set. `netns.Overlay` does the same for another
directory, such as that of Firefox in `extra/tor-browser/firefox_wrapper`.

A profile can make single files of `/etc` available in a sandbox, or mount something on them. After that, a new file in
the overlay would not appear in the sandbox. `etc` in `internal/netns` therefore remembers the paths of all mounts, and
writes to these files instead of replacing them. By then, they are already those of the set.

A `Mount` has a source, a target, a type and options. It is a recursive bind mount if it has no type. All sources are
opened before the first mount, so a mount never hides the source of another. This also means that a source in the runtime
directory does not exist, unless it is an original one. If a source contains the whole runtime directory, as `/run` does,
the runtime directory remains hidden at the target, too. Two kinds are not mounts in the strict sense:

- **Links** (`Mount.Link`) are symbolic links that the init process creates, such as `/bin` for `/usr/bin`.
- **Denied paths** (`Mount.Deny`) are covered with an empty file or directory without permissions. If the path does not
  exist, there is nothing to do.

`openTarget` finds the place of a mount and creates what does not exist on the way to it, also in directories of the host
if nothing is mounted there. In a directory of another user, it only has the permissions of this user, and the new files
belong to them. If it is not allowed to create anything, for example in `/usr`, it mounts a new directory with the same
entries on this one (`substitute`) and creates the rest in there. In a user namespace, the new directory belongs to the
user, who could replace the links in it. It is therefore read-only as soon as all mounts exist.

Programs of an earlier session can have changed the files in some directories, for example in the home directory of a
virtual user, and programs of another session can change them at the same time. A mount must not end up elsewhere because
of this:

- Everything is opened and created relative to the file descriptor of its directory.
- `openTarget` follows symbolic links itself, but not those in `/proc`. They could lead to the files of the host that the
  init process has open.
- With `Mount.Exact`, a symbolic link in the source or the target is an error.

A mount with `Mount.ReadOnly` becomes read-only only after all other mounts, because their targets can be in it.

A new file system for the root directory needs an additional step, because it does not take effect for processes that
are already running. The init process mounts it elsewhere and then exchanges it for the old one with `pivot_root`. The
old root directory is only detached after all other mounts, because it contains their sources.

## Sandbox

`internal/sandbox` converts the property `sandbox` of a profile to a configuration for the last set of the session. The
supervisor calls it before it creates the first set, so mistakes in a profile have no consequences.

| Restriction | Implementation |
|---|---|
| File system | A new, empty root directory, in which only the permitted files are mounted |
| Virtual user | A home directory of their own, and new versions of `/etc/passwd`, `/etc/group` and `/etc/hostname` |
| Another user of the system | The identity of the programs, see [User and group IDs](#user-and-group-ids) |
| No new privileges | `PR_SET_NO_NEW_PRIVS` for all programs of every sandbox, including those that run as root of the set |
| No keys of the user | A filter for system calls, see below |
| No user namespaces, or no mount namespaces | Other filters for system calls |
| Another kernel | The programs run on [gVisor](#gvisor) |

**Rules for the file system.** `rules.go` creates a tree of all paths for which there is a rule. A rule is always at the
real path of a file, without symbolic links, and the links on the way to it become part of the tree as well. Otherwise, a
file that a profile excludes could remain available under a second name, such as `/lib` and `/usr/lib`. The function
`mounts` walks through the tree from top to bottom and converts it to a list of mounts. It omits those that change
nothing, for example that of a directory in another one that is already available. The tests of the rules compare the
result with a simulation of the mounts, which looks up every path like the kernel.

**Order.** A directory always comes before what is in it. Otherwise, its mount would cover the others. The order in the
profile has no influence.

**Files at two places.** With `bind`, a file of the host can appear at another path. The rules for its own path apply
there, too, unless there is a rule for the path in the sandbox. A file that a profile excludes is therefore not
available at any place.

The paths in `blacklist` are also those that programs see. In the sandbox, they can lead to another file than on the
host: the home directory of a virtual user exists only there, and a link in a mount can lead somewhere else. That is why
pallium looks them up twice, first on the host and then, as soon as all mounts are known, in the file system of the
sandbox (`excludeVisible`). `lookup` has the same functions for both file systems. If a link in a mount leads to
different files in the sandbox and on the host, the user could mean either of them, so pallium excludes both. In all
cases, the rule is at the path on the host. The profile can use this path for something else, for example `/run` for a
new directory, while the file of the host is available in a mount of `/`. That is why a node of the tree has a separate
property for the file of the host (`node.excluded`).

**Directories without a rule.** The root directory, and others that are only there because of what is in them, are new
and empty. The home directory is a private one in memory (`host.home`), and all others are read-only.

**Files of pallium.** The directories with the configuration and the cache contain passwords, the files of all virtual
users, and programs that pallium starts outside of the sandbox. They are excluded by default. If a session of root
involves another user, this includes the directories of this user (`Settings.Hidden`). As this is only possible for
directories that exist, `createPrivateDirectories` creates them if the profile contains `paths`. Otherwise, a program
that can change `~/.cache` could put its own Tor there, for example, and pallium would start it in the next session. If
such a directory is a symbolic link that programs could replace, pallium can only warn the user (`checkHidden`).

**Protection of the rules.** The meaning of a rule must not change because programs have changed files in a previous
session. This is only possible in directories in which they can create and rename files. `host.canChange` determines
this from the owner and the permissions. For these directories, `view` and `builder` do the following:

| What a program could do | What pallium does |
|---|---|
| Replace a path in the profile by a symbolic link, so that the rule applies to another file | If there is a link in such a directory, or in one below it, the session does not start. The only exception are links that match a pattern in `blacklist`. They can only exclude more files |
| Rename a directory that contains an excluded file or the place of another mount | The kernel does not permit to rename the place of a mount. If necessary, the directory is therefore mounted on itself (`needsProtection`) |
| Rename the excluded file | It is the place of a mount as well |
| Do so nevertheless in a mount namespace of its own | A filter for system calls prevents such namespaces, see below |
| Make sure that nothing is at the path of an excluded file at the start of a session, or only a link that leads nowhere | pallium shows a warning, because the file could have another name |
| Withdraw the permission for a directory, so that it is unknown what is in it | If a rule may exclude something in it, and if programs could access it, the session does not start |

When a program renames a file, the kernel only considers the mounts of the current namespace. In a mount namespace of
its own, a program can detach the complete root directory of the sandbox, and then rename an excluded file through a
directory that it has opened before. The mount still covers the file, but only where it has been mounted. If the new
name is in a directory of which there is a second mount, for example one that the program has created itself before, it
can read the file there. It could then move it back, so that nobody would notice. If the file kept its new name, the
next session would not exclude it.

That is why programs cannot create mount namespaces if there is an excluded file in a directory that they can change
(`protectExcluded`). The [runtime directory](#mounts) counts as such a file if a profile makes its surroundings
available. User namespaces and all others remain possible, because browsers need them for their own sandbox. With
`"unpriv_user_ns": true`, and on architectures without a filter, pallium only shows a warning. Then, and if the user
changes something during the session, the following can still help: the supervisor keeps the excluded files open
(`guard.go`), compares their paths at the end of the session, and warns the user if one of them has changed. On
[gVisor](#gvisor), programs do not have this possibility, because a process outside of it renames the files.

If root runs the programs, none of this is necessary, because nothing restricts them anyway. This does not apply to
gVisor. pallium does not examine directories that are not available in the session, although programs in a session of
another profile could change them.

**Read-only files.** The programs cannot change anything in `/etc`, also not where `bind` makes the root directory of
the host available, and nothing in the directories without a rule. Otherwise, a file or a link that belongs to the user,
such as `/etc/ld.so.preload` or `/lib64`, could determine which libraries a program loads that runs as root of the set.
The init process changes the files in `/etc` through its own descriptor.

**New files on the host.** Only the target of a mount can create files on the host, see [Mounts](#mounts). The home
directory of a new virtual user has another name until the skeleton has been copied, and a lock makes a second session
wait. Otherwise, the rest of the skeleton would be missing forever if the user interrupted the first start. A temporary
home directory is a `tmpfs` in the set. The supervisor copies the skeleton to it with `internal/transfer` before the
first program starts. If another user of the system runs the programs, a thread with the permissions of this user copies
the skeleton (`sysutil.WithAccessOf`). It can contain symbolic links, which would otherwise give this user a copy of
files that only root can read. Files that the user cannot read are missing in the new home directory if the skeleton is
that of the system, because `/etc/skel` contains such files on some distributions. In all other cases, they are an
error.

**User and mount namespaces.** With `"unpriv_user_ns": false`, a filter refuses the system calls `unshare` and `setns`
for namespaces and `clone` for user namespaces. It cannot examine the arguments of `clone3`, so that this system call
seems to be missing, and C libraries use `clone` instead. The numbers of system calls depend on the architecture. On
those that are not in the list, the property is an error, and programs for an architecture that the filter does not
know cannot run. The init process installs the filter in the thread that starts the program. In this way, there is no
moment in which the process belongs to another user, but has no filter: other programs of this user could take control
of it then. This is not possible for a program in a nested user namespace, because the filter would prevent this
namespace. That is why the init process starts `pallium internal launch` in place of the program in this case. This
process installs the filter, reports success and becomes the program. If something fails, it reports the reason. Its
environment is that of the program, but it does not use it. Programs in other user namespaces have no control over it.

The filter against mount namespaces only refuses the flag for them in `unshare` and `clone`. The new mount API of Linux
(`open_tree`, `move_mount`, `fsopen`, `fsconfig`, `fsmount` and `fspick`) can create or move a mount, so the filter
makes these system calls, and `open_tree_attr`, seem to be missing, like `clone3`. A C library then falls back to the
older system calls, which the filter stops as well, instead of failing halfway through a call such as `mount`. Unlike
the filter against user namespaces, this one permits `setns`, so that it does not interfere with the sandboxes of
browsers. A program would need a descriptor for a namespace of the host to use `setns` against the sandbox, and the
kernel does not give it one. As this filter permits user namespaces, the thread can always install it.

**Keyrings.** The kernel can store keys for a user, for example those of Kerberos. These keyrings do not belong to any
namespace: programs with the same user ID can read the keys, and all programs inherit the session keyring. A filter
therefore makes the system calls `add_key`, `request_key` and `keyctl` seem to be missing for all programs of a sandbox.
On architectures that are not in the list, it only applies to the numbers of the native ones. pallium does not replace the
session keyring, because the kernel needs the keys in it for some file systems, for example if the home directory is
encrypted. gVisor does not give access to these keyrings, so programs on it need no filter. The names of the keys remain
visible in `/proc/keys`. A mount on this file would keep programs from creating a sandbox of their own, because the kernel
only permits a new `/proc` in a user namespace if nothing covers the existing one.

**The environment** of a program is that of the user, apart from the variables that describe the user, and those that
lead to their home directory (`Account.Environment`). Another user of the system also gets no `XDG_RUNTIME_DIR` and no
address of the D-Bus, because they have no access to them.

A program that the user starts as root of the set has power over the sandbox. If it is a shell and reads a `.bashrc`
that another program has created in the home directory of the virtual user, that program has this power, too. In a
sandbox with files of its own, programs of root therefore start in the root directory, which is also their home
directory and in which nobody can create files. They only get the variables for the terminal and the language, and
`PATH` only contains directories of the system (`Account.Root`).

## gVisor

[gVisor](https://gvisor.dev/) is a kernel that runs as a normal process and handles the system calls of the programs
itself. With the property `gvisor`, the programs in the last set of a session run on it:

```
pallium internal init             init process of the set
├─ runsc run …                    starts the processes of gVisor
│  └╌ pallium internal guest-init       PID 1 on gVisor
└─ runsc exec …                   one process for each program
   └╌ pallium internal guest-program    wrapper of the program
      └╌ firefox …                      program
```

The processes behind a dotted line run on gVisor. The kernel of the host does not know them. Everything else is as
without gVisor: the init process creates the same mounts, and gVisor uses the network namespace of the set
(`--network=host`). Tunnels, DNS servers, port forwarding and the rules for the file system therefore work in the same
way, and a program that gets out of gVisor is still in the set.

**Start.** The init process starts gVisor when the network and the mounts are complete, because gVisor reads the
interfaces and routes only once. Before that, no program can start in the set. If gVisor ends unexpectedly, no program is
left, so the session ends with the reason as the error.

**Mount namespace.** `runsc` gets a mount namespace of its own (`replaceRootForRunsc`). It only contains `runsc` with its
directory `gvisor-bin`, `/dev/null`, `/proc`, an empty `/tmp`, the configuration, and the root directory of the set. A
profile can therefore exclude `runsc` from the sandbox, and programs cannot change it. It is no longer available when the
set has got its new root directory. That is why the init process creates a mount without a place before (`open_tree`), and
gives it one later (`move_mount`). Both system calls exist since Linux 5.2. The namespace receives later mounts from the
set, for example those that [cover new name services](#dns).

**File systems of gVisor.** `/dev`, `/proc` and `/sys` come from gVisor. Root on gVisor can unmount them. Therefore, the
directories of the set below them are covered in the mount namespace of `runsc`, so that not those of the host appear.

**Programs.** `runsc` can start programs, but it does not behave like the init process. For example, it cannot create a
user namespace in which the program has the ID of the user, it reports errors only as text, and it does not end a process
group. That is why it only starts pallium itself again, as a wrapper. The wrapper gets the same request from the init
process as the init process has got from the client, and starts the program with the same code (`server.start`). The
executable of pallium does not have to exist in the sandbox, because `runsc` gets it as an open file (`--exec-fd`).
Orphaned processes become children of `guest-init`. It also ends all processes at the end of the session, because the init
process of the set cannot see them.

**Standard files.** gVisor can use files of the host, but it treats some of them differently than Linux does. `stdio.go`
and `guest.go` compensate for this:

| File | Difference on gVisor | Solution |
|---|---|---|
| Regular file | The program starts at the beginning instead of the current position, so it would overwrite what is already in the file | The program writes to a pipe, and the init process passes on the data. For the input, the wrapper sets the position and reports it at the end, so that the next program continues there |
| Pipe, device | gVisor makes the file non-blocking for all processes that use it, which can then fail | The init process opens the file again. If it has no permission for this, it passes on the data |
| Connection | When the program closes the file, gVisor ends the connection for all processes. It only supports Unix sockets | The init process passes on the data |
| Any output | A program that writes although nobody reads any more does not get `SIGPIPE`, so `yes \| head` would not end | The program writes to a pipe on gVisor, and the wrapper passes on the data |

If the init process passes on the input, it only takes what the program reads. This is necessary for scripts that programs
such as `ssh` and `socat` send to a shell, because the next command of the script is part of the same input. The init
process therefore copies the input to a pipe without removing it (`MSG_PEEK`, `tee`), and removes a part only when the
program has read it from the pipe.

`runsc exec` makes the user of the program the owner of its own standard files. The files of the host are therefore passed
in addition to them, and the wrapper gives them to the program as its standard files. The only exception is the terminal
that the init process has created for the program.

The exit status arrives only after all output that the program has written. After `SIGTERM` or `SIGHUP`, or if the session
ends, nobody may be left who reads this output. In this case, the exit status arrives one or two seconds after the end of
the program (`awaitOutput`), and what others read later is still passed on as long as the session exists.

**Terminal.** The init process creates the terminal, as for all other programs. It is the controlling terminal of
`runsc exec`, which passes the signals for Ctrl+C or a new size on to gVisor. The wrapper gives it up in favor of the
program.

**Privileges.** These are the decisions about what gVisor and the programs on it may do:

- The wrapper has only the capabilities that it needs: none for another user of the system, and `CAP_SETFCAP` for the user
  who has started pallium, because this is necessary for mapping root. The program has none in both cases. Programs that
  run as root have capabilities, but only on gVisor. All processes have `no_new_privs`.
- In contrast to Linux, gVisor does not protect PID 1 from signals. `guest-init` therefore has a user ID that nobody else
  has, and only the capability to end the processes of others. Root on gVisor can still end it, and then the session ends.
- The init process does not trust the wrapper, which a program that runs as root can control. It checks its messages like
  those of any other client, and waits for it at the end of the session only for a limited time.
- Because of `--network=host`, gVisor passes network connections on to the kernel of the host. The network stack of gVisor
  would protect this part of the kernel, too, but it would need a network interface and routes of its own. It would no
  longer be certain that programs on gVisor use the network in the same way as all others.
- `runsc` does not get the option `--net-raw`. Only root could use raw sockets anyway, and gVisor would need access to
  further parts of the kernel of the host, such as packet sockets.
- Programs can connect to the Unix sockets of the host that the profile makes available (`--host-uds`), as without gVisor.
  However, they cannot send their identity or open files there. If a server needs this, a process of pallium on gVisor
  provides another socket and passes on the data (`Namespace.ServeOnGuest`).
- The programs see changes to files immediately (`--file-access=shared`), and change the files themselves instead of a
  copy in memory (`--overlay2=none`). Otherwise, `pallium cp` and two sessions of the same virtual user would not work.
- A separate process of gVisor accesses the files (`--directfs=false`). By default, the kernel of gVisor would do this
  itself, from a mount namespace in which the mounts of the sandbox do not exist. Programs could then rename and delete
  excluded files, see [Sandbox](#sandbox). It would also need more privileges. Operations with many files take two to
  three times as long because of this, but reading and writing does not.

### Decision: pallium as the helper program

The former version in Python had a small helper program in C for gVisor, `gvisor-init`. pallium now uses its own
executable. It is a statically linked program as well, so it works in every sandbox, and it does not have to be a separate
file. There is no second implementation of the start of a program, and no C compiler is necessary to build pallium.

pallium starts the released program `runsc` instead of containing gVisor as a Go library. gVisor often has new releases,
some of which fix vulnerabilities, and users should not have to wait for a new release of pallium.

## Windows and sound

The properties `gui` and `audio` give programs access to the screen and the speakers of the user. This is the user on
whose behalf pallium runs (`sandbox.OwnerOf`), so after `sudo`, it is not root. Their servers are reached by a thread with
their identity (`Account.Act`).

`internal/session/desktop.go` connects `internal/gui` and `internal/audio` with the session. Both provide mounts for the
last set, and determine environment variables for its programs:

| Variable | Value |
|---|---|
| `DISPLAY`, `XAUTHORITY` | The X server of the session, and the file with the cookie for it |
| `WAYLAND_DISPLAY` and others that make programs use Wayland | Removed if the X server is a nested one |
| `PULSE_SERVER` | The socket for sound |
| `PULSE_COOKIE`, `PULSE_RUNTIME_PATH` | Removed, because they describe the daemon of the user |
| `XDG_RUNTIME_DIR` | A new directory for sockets if the sandbox has files of its own |

### Access to an X server

A program needs two things: the socket of the server in `/tmp/.X11-unix`, and usually also a cookie, a secret that it
finds in the file `$XAUTHORITY` or `~/.Xauthority`. `internal/gui` knows the format of this file and the few messages of
the X11 protocol that pallium needs. For this, no C library is necessary.

- **Name of the computer:** An entry in the file usually applies only to the name of the host. A session has another one.
  Its programs therefore get a file with a single entry for all names.
- **Check:** pallium connects to the display of the user itself before it starts anything. If this fails, the session does
  not start.
- **Permanent connection:** The first connection remains open until the end of the session. An X server resets itself, or
  ends, when its last client disconnects. If the programs of the session were the only clients, the next one could fail
  at this moment. If the server is just resetting itself after another session, the check waits for it (`duringReset`).
- **Directory for the sockets:** If the programs see the files of the host, there has to be a directory `/tmp/.X11-unix`
  for the mounts, but it is missing on a computer without an X server. Then, pallium creates it. Every session has a lock
  on the directory, so that only the last one removes it (`keepDirectory`). The kernel would otherwise remove the mounts
  in the other sessions, too.

Without the property `gui`, programs that see the files of the host can use the server as usual. Only the name of the
computer is a problem in this case. That is why a copy of the authority file covers the original one in the last set. It
contains the entries for the host a second time, with the name of the session (`Display.keepCookies`). If this is not
possible, the session starts nevertheless. When the host replaces the file, the kernel removes the mount.

Mounts that cover a file of the user do not follow symbolic links (`Display.cover`). After `sudo`, the user could
otherwise determine which file of root they replace.

### Nested X server

With `"gui": true`, the programs of a session have an X server of their own. [Xpra](https://xpra.org/) provides it and
shows the windows on the display of the user:

```
supervisor
├─ pallium internal init        PID 1 in the namespaces of the server of Xpra
│  └─ xpra start …              server of Xpra
│     └─ Xvfb …                 X server for the programs
├─ xpra attach …                client of Xpra, on the host
└─ pallium internal init        PID 1 in the last set of the session
   └─ firefox …                 program
```

- **Isolation:** Programs can attack the server by what they send to it. It therefore runs in a sandbox like that of a
  temporary virtual user. It has no network and no access to the files of the user. Only the client runs on the host,
  because it needs the display. If the display belongs to root, the server runs with an ID that nobody else has. The
  sandbox contains the directory in which Xpra is installed. If other files could be there, for example because it is the
  home directory, this is an error (`installation`).
- **Order:** The server starts before the hops, because both take their time. The supervisor waits for it before it
  creates the last set, since a mount for the socket requires that it exists. The programs only start when the client
  shows windows. Otherwise, a short message could have disappeared before the user sees it.
- **Number:** The server has the same number as the display of the user. A program that ignores `DISPLAY` finds the nested
  server there, and not the one of the user.
- **Content of windows:** Server and client share the file `pixels`, which is in memory, because this is much faster than
  the socket. They use the socket if they belong to different users, or if there is not enough space.
- **Wayland:** Many programs prefer Wayland to X11. If the programs see the files of the host, an empty file covers the
  sockets of the compositor, and the variables that lead to it are missing.
- **Unexpected end:** If one part of Xpra ends before the session, the user gets a message. The programs continue.

The directory `gui` of the session contains the following. Of this, the server only sees `server`, `sockets/x` and
`pixels`:

```
gui/
├─ server/        directory of the server: configuration, cookie, and the socket for the client
├─ client/        directory of the client: configuration, and the cookie for the display of the user
├─ sockets/x/     the /tmp/.X11-unix of the X server
├─ x11            second link to the socket of the X server
├─ etc/           changes to /etc in the namespaces of the server
├─ authority      cookie for the programs
├─ empty          covers the sockets of Wayland
└─ pixels         content of the windows
```

After `sudo`, `server` and `client` belong to the user, who could replace the files in them by links to others. pallium
therefore hands the directories over when it does not need them any more. For the same reason, the mount for the programs
does not use the socket in `sockets/x`, where the X server can change everything, but the second link (`pin`).

**Configuration.** Xpra has several hundred options, and can do much more than showing windows. The configuration of the
system and of the user apply, for example those for the clipboard. The options of pallium replace theirs
(`commonOptions`). They switch off everything that ends the session, starts further programs, uses the network, plays
sound, or gives programs access to the host: opening files and links there, transferring files, printing, the camera and
D-Bus. A new version of Xpra can add options that belong in this list.

They also switch off OpenGL, with which the client could draw the windows faster. Xpra saves in the configuration of the
user whether OpenGL works (`conf.d/90_configure_tool.conf`), but this can be outdated or wrong. With a software renderer,
which is usual in virtual machines, version 6.4.4 then fails to draw all windows that can be transparent, such as those of
Chromium and Firefox. The user only sees their frames, and `pallium --loglevel DEBUG` shows the message
`Error presenting FBO`.

Both parts of Xpra read the configuration of the system and one file of pallium, which contains the options of the user
as well. With several files, the version of Xpra would determine which of them comes last.

There is no option for some features that do not work in every version of Xpra. Environment variables switch them off
(`xpraVariables`). Without them, some windows would not appear, or would not have a title.

The disk image of the tests contains version 3.1. `TestGUI` has also passed with the versions 5.1.7, 6.5.6 and 7.0. If you
change something here, repeat this: start a virtual machine with `vmtest shell -internet`, install the packages from
[xpra.org](https://xpra.org/) in it, and run `integration.test -test.v -test.run '^TestGUI$'`.

### Direct access

With `"gui": "expose"`, the programs use the server of the user. The directory `/tmp/.X11-unix` of the last set contains
only its socket. This requires a server with a socket in the file system: other computers, and sockets that have only a
name, belong to the network of the host.

If the programs run as another user, pallium first tries whether this user has access with the cookie. If not, it adds
the user to the access list of the server. On gVisor, it is gVisor itself that connects to the server, so its user counts.

Several sessions can need the same entry in this list. While they run, all of them have a shared lock on the file
`x11-<ID>-<user ID>` in the runtime directory. The ID is a hash of the path of the socket. The last session removes the
entry together with the file. If the file is empty, no session has added the entry, so it stays. If a session has been
killed, the next one with the same file removes the entry at its end.

### Sound

```
program ── socket ── supervisor ── PulseAudio daemon of the user
```

The supervisor contains a proxy for the protocol of PulseAudio. For each connection of a program, it opens one to the
daemon.

- **Commands:** The proxy only passes on commands that concern sound (`permittedCommands`), and answers the others with an
  error. Otherwise, a program could load a module into the daemon, which has access to files and to the network.
- **Properties:** Programs describe themselves and their sound with properties, such as a title. The proxy only passes on
  those that are nothing more than a description (`permittedProperties`). Others are instructions: PulseAudio loads the
  filter that a program wants, and PipeWire can configure the whole stream in this way.
- **Identity:** The daemon recognizes its user by the identity that the kernel confirms for the other end of the
  connection, or by a cookie. The proxy sends those of the user. In this way, every user can run the programs, and they
  never get the cookie.
- **Shared memory:** Usually, programs share memory with the daemon. The proxy tells the daemon that this is not possible,
  so all data uses the socket.
- **Place:** Programs find the socket through `PULSE_SERVER`. Some of them ignore the variable. If the programs see the
  files of the host, the socket therefore also covers that of the daemon.
- **Number:** A daemon accepts 64 connections. The proxy opens at most 32 of them, so that the user can still hear
  something else.
- **Restart:** If the daemon starts again, programs can use it as soon as they connect again.
- **gVisor:** The clients of PulseAudio send their identity as well, which is not possible with sockets of the host, see
  [gVisor](#gvisor). They use the socket of a process on gVisor, which passes the data on to that of the proxy.

PipeWire provides the same protocol. This has been tried by hand with version 1.0.5. pallium does not support its own one,
because programs that can only use this one are rare.

## Terminal and signals

If standard input, output and error of the front end are all terminals, the program gets a new pseudoterminal:

- The init process creates it, so that its name is valid in the namespaces, and sends the controlling side to the front
  end.
- The front end puts the terminal of the user into raw mode and copies the data in both directions. Special keys such as
  Ctrl+C have their effect in the new terminal.
- When the size of the window changes, the front end changes the size of the new terminal.
- The front end restores the mode of the terminal on every way out.

Otherwise, the program gets the files of the front end directly, for example if the output goes to another program. If one
of the files is a terminal, a second one with a copy of the data would not be suitable: the other program can use the
terminal of the user at the same time, as `less` does, so the front end must not take its input. The disadvantage is that
a process which remains in the session afterwards can still read from this terminal.

In both cases, the terminal of the user is not the controlling terminal of the program, so the program cannot type
commands into it.

The front end passes `SIGINT`, `SIGQUIT`, `SIGTERM`, `SIGHUP`, `SIGUSR1` and `SIGUSR2` on to the process group of the
program. It keeps ignoring signals that were already ignored when it was started, as is the case after `nohup`. If the
program does not end within five seconds after `SIGTERM` or `SIGHUP`, the front end sends `SIGKILL`.

The shell of the user knows only the front end. The kernel does not apply its rules for background jobs to the program,
because the program belongs to another session. The front end therefore has to do this:

- When the user stops the front end with Ctrl+Z, it stops the program first. The shell continues both of them.
- As a background job, for example after `pallium run firefox &`, the front end copies only the output of the new
  terminal, because the input is for the shell. It checks regularly whether it has come to the foreground. Neither the
  kernel nor every shell reports this.
- A program that would get the terminal of the user directly gets `/dev/null` instead if it starts in the background.
  Otherwise, it could take away what the user types into the shell.

### Questions to the user

The supervisor and its helpers have no controlling terminal. Only the front end can ask the user something, for example
the password of an SSH key. A question of `ssh` takes this way:

```
ssh ── pallium-askpass ── supervisor ── front end ── terminal
```

- `ssh` can start another program for its questions, whose path is in the variable `SSH_ASKPASS`. In the set, this is
  pallium itself at a second place. The name of this file determines what it does, because `ssh` chooses the arguments.
  It sends the question to a socket of the supervisor in the network namespace of the hop, which has no path.
- The supervisor passes the question on to the front end. This is only possible during the setup, because the terminal
  belongs to the program of the user later. If there are several questions, the user gets one after another.
- The front end opens its controlling terminal, so that this works even if the output goes to a file. The user does not
  see what they type, unless `ssh` wants to know whether a server is the right one. The front end restores the mode of
  the terminal afterwards, also if the user interrupts it. The text can come from a server, so control characters in it
  are replaced.
- As a background job, the front end does not use the terminal for its question. After two seconds, it stops itself, so
  that the shell tells the user about it. The kernel would do the same at once. But with `kill %1`, a shell also
  continues a job, and it has to end then instead of stopping again. When the user continues the front end in the
  foreground, it asks the question again.
- The answer is not written to any file, argument or variable.

The questions of `openvpn` arrive through its management interface instead. The rest of the way is the same.
[Scripts](#scripts) read the answers from the terminal themselves.

If there is no terminal, or if the user forces `ssh` to use another program with `SSH_ASKPASS_REQUIRE`, pallium does not
interfere. If the hop runs `ssh` as a user who is not permitted to execute pallium, questions are not possible, and
pallium warns about this. Programs that use pallium as a package can answer the questions with the option `Ask`.

## Cleanup

Whoever creates something registers a function that removes it with `sysutil.Cleanup`. The functions run in reverse
order, each of them once, and all of them even if some fail. Signals do not interrupt anything. They cancel a
`context.Context`, whereupon the program returns through its normal path and cleans up on the way.

| Event | Consequence |
|---|---|
| The program ends | The front end closes the connection to the supervisor, waits until the supervisor has cleaned up, and returns the exit status |
| `SIGINT` or `SIGTERM` during the setup | The front end closes the connection. The supervisor cancels the setup and cleans up |
| An error during the setup | The supervisor cleans up and reports the error |
| `SIGTERM` to the supervisor | It cleans up. The init processes end their programs, so the front end ends as well |
| `SIGKILL` to the front end | The kernel closes the connection. The supervisor cleans up, and reports errors itself |
| Nobody reads the messages any more, for example because the terminal has been closed | The front end can end because of this. All other processes ignore it, so that they can still clean up |
| `SIGKILL` to the supervisor | The kernel closes the connections to the init processes and sends them and the helpers `SIGKILL` (`PR_SET_PDEATHSIG`). Processes, namespaces and their interfaces disappear. Only files, [changes to the network of the host](#network-of-the-host) and processes that a helper has started on the host remain |

At the end of a session, the init process sends `SIGTERM` to all processes in its PID namespace, and `SIGKILL` if some
of them still run after two seconds. It tells the front end how the program has ended, and then ends itself. The kernel
would kill any remaining process.

A program can end immediately after it has sent something, because the kernel still delivers the data. If the network
disappeared at the same moment, the data would be lost. That is why the network of a set lasts longer than its programs.
The supervisor removes a session in this order:

1. It ends the programs in the last set, and waits until other computers have confirmed the receipt of their data.
2. It removes the bridge.
3. It closes the forwarded ports as soon as the clients have received the answers of the programs.
4. It removes the link between the last set and the previous one, or the host. If a network stack in user space is this
   link, it first passes on what it has received. After that, the last set disappears.
5. It repeats the steps 1 and 4 for the previous sets.

The external programs of a hop pass data on as well, but cannot tell how much they still have in their own memory. The
supervisor waits until the kernel has nothing more for them, everything that they have sent has been confirmed, and they
are not running. This is not always sufficient:

- `ssh` can have accepted a connection while the server is still opening it. The supervisor therefore also waits until
  `ssh` has closed the connections of the network stack.
- `tun2socks` accepts data from a program before the proxy has answered, and waits for the answer meanwhile. The kernel
  knows how much has arrived in each connection. As long as this is less than an answer, the program is not ready.
- The relays of the Tor network discard the data that they have not passed on yet as soon as `tor` ends. They do not
  confirm what has arrived at the server. The supervisor therefore only ends `tor` when it has not sent anything for one
  second.

Nobody confirms the receipt of datagrams. A SOCKS proxy stops passing them on when its association ends. The network
stack therefore only ends when it has not sent it any for 100 milliseconds. If an association is still being
established, the datagrams for it get up to three seconds.

In each step, the supervisor stops waiting if other computers have not confirmed anything for two seconds, or after ten
seconds at the latest, and warns the user that data has been lost. In the case of Tor, these are five seconds instead of
two, because it can take longer until the relays accept more data. If the end of the session takes longer than three
seconds, a message explains what it is waiting for.

A server that has not received everything by then must not think that its data is complete. A network stack in user
space and the forwarded ports therefore reset the connection. If the kernel connects the session with the host, the
server is not told anything, because the program that has opened the connection does not exist any more. This is the
same as if the computer had been switched off.

The kernel removes network interfaces in the background. When the supervisor has ended, an interface on the host that is
connected with a namespace can still exist for a moment.

`PR_SET_PDEATHSIG` refers to the *thread* that has started a process. Go ends threads at times of its own choosing,
which would kill the process too early. `sysutil.Start` therefore starts all processes with this setting on one thread
that lives as long as the program.

## Trust boundaries

Programs in the namespaces are not trusted. If they run as the user, they have no power over their set. They have the
same user ID as the init process, but the kernel does not let them control it like a debugger, because it belongs to
another user namespace.

If programs run as root of their set, they can also control its init process. This has consequences:

- The supervisor does not carry out requests of an init process. It checks the answers like any other input.
- The user namespaces of the sets are siblings, so taking over one init process does not help against another.
- A program can reach the executable file of its init process through `/proc/1/exe`, even if the file is hidden in the
  file system. If the user could change this file, pallium runs the init process from a sealed copy in memory instead.
  Otherwise, a program in a sandbox could replace pallium itself.
- The environment of the init process is empty, because `/proc/1/environ` is readable for programs.
- The init process has no file of the user open. Its error messages go through a pipe, because `/proc/1/fd/2` would lead
  to the terminal of the user otherwise.
- The packets of the first set are input for the kernel of the host or for the [network
  stack](#network-stack-in-user-space). [Services on the loopback interface](#services-of-the-host) remain out of reach.

Root of a set can also remove the mounts of the init process. What they have covered becomes visible again: the `/proc`
of the host and the state of the sessions. Only a [new root directory](#mounts) prevents this, because nothing is below
it. Without one, all programs can access the files of the user on the host anyway.

With root privileges, programs that run as root are not confined by any of this: they are root of the host. For example,
they can mount a disk or load a module of the kernel. This also applies to a sandbox, so pallium shows a warning, unless
the profile contains the property `user`.

In a [sandbox](#sandbox), the following applies in addition:

- Files that are not permitted are not only hidden: there is no mount below which they could appear again. Paths that a
  profile excludes in a permitted directory are the only exception. This is why programs [cannot create mount
  namespaces](#sandbox) then. Those that run as root of the set can remove the mount nevertheless.
- A program that runs as root of the set belongs to the same user namespace as the init process, and can control it. The
  init process therefore closes all files outside of the sandbox after the mounts. It only keeps its own version of
  `/etc`, because the DNS servers can change later.
- The home directory of a virtual user and all permitted files of the user can have been changed by the programs. pallium
  does not trust them in the next session.
- The programs cannot simulate input for the shell of the user. They can use the terminal only through pallium, which
  passes on the data, unless the user redirects a part of the input or output, see [Terminal and
  signals](#terminal-and-signals).

The properties [`gui` and `audio`](#windows-and-sound) make a sandbox permeable to a certain extent:

- The programs can take over the nested X server and the server of Xpra, but these have access to nothing else. The client
  of Xpra on the host processes what the server sends. A vulnerability there would lead out of the sandbox. This is the
  main reason for switching off everything in Xpra that is not necessary.
- With `"gui": "expose"`, there is no isolation from the desktop at all. The programs can type into the terminal of the
  user, for example.
- With `audio`, programs can record.

With [gVisor](#gvisor), programs have no contact with the kernel of the host, and do not see any of its processes, not
even the init process of the set. Root on gVisor has no power over them either. However, gVisor accesses the files of the
sandbox on behalf of the programs. Programs that run as root can therefore change them, also with root privileges on the
host. This is why the warning mentioned above does not depend on gVisor.

## External programs

pallium does itself what the kernel or a Go library offers. It does not need tools such as these:

| Purpose | Tools | Package that does it |
|---|---|---|
| Creating namespaces and running programs in them | `unshare`, `nsenter`, `setpriv` | `internal/reexec`, `internal/netns` |
| Mounts, the root directory | `mount`, `umount`, `pivot_root` | `internal/netns` |
| Interfaces, addresses, routes, routing rules, kernel parameters | `ip`, `bridge`, `ethtool`, `sysctl` | `internal/network` |
| Firewall rules, address translation, marks | `nft`, `iptables` | `internal/nft` |
| Network access without root privileges | `slirp4netns`, `slirpnetstack` | `internal/netstack` |
| Sending traffic through proxies | `tun2socks` | `internal/netstack`, `internal/proxy` |
| WireGuard | `wg`, `wg-quick` | `internal/wireguard`, `internal/network` |
| Configuration of the machines at a bridge | `dnsmasq` | `internal/dhcp`, `internal/dns` |
| Recording packets | `tcpdump` | `internal/capture` |

A session therefore does not depend on what is installed, not even on the versions of these tools. Errors come from the
kernel instead of the output of a program, and nothing has to be parsed. `TestWithoutPrograms` runs pallium in a root
directory that contains no other program.

There are only four reasons to start another program:

- The user wants to run it in a session, or their profile contains it as a script.
- A profile asks for `slirpnetstack` or `slirp4netns` with the property `slirp_backend`, or for `tun2socks` with
  `tun2socks_path`.
- A profile asks for [gVisor](#gvisor), whose program is `runsc`.
- It is an application that no Go library can replace, such as OpenVPN or Xpra. There are Go libraries for SSH, but they
  know neither the configuration of the user, for example for jump hosts, nor all types of keys, nor the options in
  `ssh_args`. The Tor Project offers implementations in C and Rust, but not in Go.

`sysutil.LookupTool` finds such a program, and `pallium debug` shows whether it is installed. It looks at the following
places one after another:

1. The global configuration can name another program or its path. In this case, the next three steps do not apply.
2. Tor and gVisor can be [a part of the executable](#the-bundle).
3. Programs that have been installed together with pallium are in the directory `../lib/pallium`, starting from the
   directory of the executable. For `/usr/local/bin/pallium`, this is `/usr/local/lib/pallium`, where `install.sh` puts
   gVisor. The directory only counts if nobody can write to it and to its parent directories `lib` and `/usr/local` but
   root, the owner of pallium, and a group that can also replace pallium itself. Otherwise, another user could make
   pallium start their program, for example if the executable is in a subdirectory of `/tmp`.
4. `/usr/local/lib/pallium` also counts if the executable is elsewhere, for example in `dist/bin` after `go build`. The
   conditions are the same, with the owner of `/usr/local/bin` as that of pallium. This is root, whose number is another
   one in the user namespace of a session without root privileges.
5. The directories in `PATH`.
6. `/usr/local/sbin`, `/usr/sbin` and `/sbin`, which are not in the `PATH` of every user.

`TestExternalPrograms` in `cmd/pallium` knows all places in the source code that may look
for programs or start them, and fails if there is a new one. `TestDependencies` makes sure that other modules do not
start any.

### The bundle

The package `dist` builds the files of a release. Those whose names contain `bundle` also contain Tor and gVisor, which
are the only other programs that most users need. The repository contains neither of them. `dist/downloads.txt` has the
addresses and checksums of the versions from the Tor Project and from gVisor. A build tag and an overlay for the
compiler make their files a part of the executable, together with their licenses, which `pallium licenses` shows.

A program cannot run from within another file, so the first session that needs it unpacks it (`internal/bundle`):

- The files are in `/var/cache/pallium` if root runs pallium, and otherwise in `pallium` in the directory for caches of
  the user. Nobody else can write to it.
- The name of the directory contains a checksum of all files. Another version of pallium thereby unpacks its own
  programs, and deletes the previous ones. Each session keeps a lock on the directories it uses, so that they stay until
  its end.
- The directory gets its name when all files are complete. If one is missing later, for example because a program has
  cleaned up the cache, the next session unpacks them again.

Tor comes with its own libraries, except for the C library and zlib. It would also look for its configuration and its
country database at the places of the computer on which it was built. `useBundledTor` sets all of these paths. Tor needs
the C library of GNU. If it is missing, as on Alpine Linux, pallium behaves as if Tor were not a part of the executable.

The same commit always results in the same files, see [Building](/README.md#building). The version of Go is therefore
fixed by `go.mod`, and `dist.Environment` ignores the settings of the user. `TestRelease` runs such an executable on
unmodified systems of several distributions.

## Packages

| Package | Content |
|---|---|
| `cmd/pallium` | The program |
| `pkg/pallium` | The Go package for other programs |
| `internal/cli` | Commands, their arguments and their output |
| `internal/config`, `internal/jsonconf` | Reading and checking [profiles](#profiles), and the directories that pallium uses |
| `internal/hops` | The types of hops with their properties |
| `internal/session` | Building a session, its files, and finding and stopping sessions |
| `internal/transfer` | Copying and moving files between sandboxes and the host |
| `internal/logging` | Format and level of log messages |
| `internal/security` | Privileges of pallium, and the user on whose behalf it runs |
| `internal/netaddr` | Parsing addresses and networks |
| `internal/reexec` | Hidden commands: starting pallium again in another role |
| `internal/bundle` | [Tor and gVisor in the executable](#the-bundle) |
| `internal/ipc` | Messages with file descriptors over Unix sockets |
| `internal/sysutil` | Cleanup, processes in the background, their output, external programs, kernel parameters |
| `internal/supervisor` | Both sides of the connection between front end and supervisor, including questions to the user |
| `internal/netns` | Sets of namespaces, the init process, mounts, starting programs and joining sessions |
| `internal/sandbox` | Restrictions of the file system, virtual users, and the identity and environment of programs |
| `internal/gvisor` | What pallium knows about `runsc`: where it is, its arguments and its configuration. `internal/netns` starts it |
| `internal/gui` | Access to X servers, and the nested one of Xpra |
| `internal/audio` | The proxy for the PulseAudio daemon of the user |
| `internal/network` | Links between namespaces, addresses, routes, forwarding, the bridge, TUN and TAP devices, the state of the host, and waiting until data has been delivered |
| `internal/netstack` | The network stack in user space. This is the only package that contains a part of gVisor |
| `internal/tunnel` | The tunnels of the hops: their network interfaces and the programs at their other end |
| `internal/proxy` | Client for SOCKS and HTTP proxies |
| `internal/wireguard` | Configuration files of WireGuard, and sending the settings to the kernel |
| `internal/slirp` | Connecting a set with the host through a network stack in user space: the embedded one or an external program |
| `internal/forward` | Port forwarding |
| `internal/relay` | Passing on data between two connections, and sockets for protocols without connections |
| `internal/nft` | Firewall rules, address translation and packet marks |
| `internal/capture` | Recording the packets of network interfaces |
| `internal/dhcp` | Configuration of the machines at a bridge: DHCP and router advertisements |
| `internal/terminal` | Pseudoterminals, raw mode, copying between two terminals, and asking the user a question |
| `internal/dns` | Reading and writing `resolv.conf`, and passing DNS queries on, also over TCP |
| `extra/licensing` | The licenses of everything that is part of an executable |
| `extra/tor-browser/firefox_wrapper` | A separate program that starts Firefox with further settings |
| `dist` | Building the [files of a release](#the-bundle) |

## Rules for new code

- Do not call `unshare` or `setns` directly. Use `netns.Create` and `Namespace.Do`.
- Use the files and sockets of the calling user only in `Account.Act`. Otherwise, root would follow a link that this user
  has created. If root creates a directory for another user, it has to belong to root until everything in it is complete.
- Do not open a path in a sandbox with the functions of the package `os`. Use `internal/transfer`, or `openat2` with
  `RESOLVE_IN_ROOT`.
- A property of a profile that has no effect must be an error, see `checkSupport`. This includes unknown ones, see
  `jsonconf.Value.Object`.
- Do not use `netlink.NewHandleAt`, or functions of other libraries that switch to a namespace and back. They ignore
  that the way back can fail, and the scheduler would use the thread for something else. Create the handle in
  `Namespace.Do`.
- Change the network of the host only in `network.Host`, which holds the lock. Every change must be removable by another
  session, so it has to contain the name of an interface, or the original state has to be in the shared state first.
- Do not run tools such as `ip`, `nft`, `mount` or `sysctl`. Use a system call, netlink or a Go library, see
  [External programs](#external-programs).
- Do not set `Pdeathsig` without `sysutil.Start`.
- Do not call `signal.Ignore` in a process that starts programs, because they would inherit it. Use `signal.Notify`.
- Register the cleanup immediately after each successful step, not at the end of the setup.
- Processes that pallium starts on the host need a time limit for their end. Use `sysutil.Start`.
- Whatever confirms the receipt of data before it has passed it on must continue until it has done so, see
  [Cleanup](#cleanup). Use `relay.Transfers`, or `network.AwaitClosing` and `network.AwaitIdle` for external programs.
  If it is a process of its own, `network.AwaitDelivery` has to know its ID to notice its progress.
- Everything that passes traffic of a session on to the host must respect `netstack.Unavailable`, or use the firewall
  rules of `internal/network`. Otherwise, programs could reach [services of the host](#services-of-the-host).
