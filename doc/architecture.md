# Architecture

This document describes the processes, namespaces and mounts of the Go version of pallium: who creates them, who may use
them, and who removes them. Read it before you change `internal/netns`, `internal/supervisor`, `internal/terminal` or
`internal/sysutil`, or if you want to run something in the namespaces of a session.

- [Processes](#processes)
- [Why pallium starts itself again](#why-pallium-starts-itself-again)
- [Creating namespaces](#creating-namespaces)
- [User and group IDs](#user-and-group-ids)
- [Running programs](#running-programs)
- [Joining a session](#joining-a-session)
- [Network namespaces and threads](#network-namespaces-and-threads)
- [Mounts](#mounts)
- [Terminal and signals](#terminal-and-signals)
- [Cleanup](#cleanup)
- [Trust boundaries](#trust-boundaries)
- [Packages](#packages)
- [Rules for new code](#rules-for-new-code)

## Processes

```
pallium run …                    front end    identity and terminal of the user
└─ pallium internal …            supervisor   one per session, builds and removes everything
   ├─ slirp4netns …              helper       uses the network of the host
   ├─ pallium internal init      init         PID 1 in the namespaces of the first hop
   │  └─ openvpn …               program
   └─ pallium internal init      init         PID 1 in the namespaces of the next hop
      └─ firefox …               program      the command of the user
```

| Process | Namespaces | Task |
|---|---|---|
| Front end | those of the host | Reads the configuration, starts the supervisor, passes on input, output and signals, returns the exit status |
| Supervisor | those of the host. Without root privileges, it has a user namespace of its own | Creates the namespaces, connects them, starts the helpers, answers requests to join the session, cleans up |
| Init process | a set of its own: network, mount, PID, IPC and UTS. Without root privileges, also user | Sets up the mounts, starts programs, collects ended processes. Its end is the end of its namespaces |
| Program | those of its init process. Without root privileges, usually one more user namespace | |

A set of namespaces belongs to a hop, or to the programs of the user. The supervisor does everything between two sets,
such as connecting them with a pair of virtual network interfaces.

The supervisor is separate from the front end for two reasons: it can clean up when the front end has been killed, and
only a new process can become root in a user namespace while the front end keeps the identity of the user. With root
privileges, no user namespace is needed, but the processes are the same. There is only one code path.

## Why pallium starts itself again

The Python version forks and calls `unshare` and `setns` in the child. A Go program cannot do that:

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

## User and group IDs

Without root privileges, a user may map only one ID to a user namespace, which is their own. pallium maps it to 0,
because mounts and network settings require root. Most programs should see the user's real IDs, however. For them, the
init process creates one more user namespace that maps the IDs back. Such a program has no capabilities, neither in this
namespace nor outside of it.

| Session | A program as root | A program as the user |
|---|---|---|
| without root privileges | Starts in the user namespace of the set | Starts in a nested user namespace: real ID → 0 |
| with root privileges | Starts as root of the host | `setgroups`, `setgid` and `setuid` before the start |

`security.IsRoot` returns true in a user namespace. Only the front end may call it.

## Running programs

Every program has a connection to the init process that starts it. The supervisor and the front end use the same
messages:

| Direction | Message | Content |
|---|---|---|
| → init | `program` | Arguments, environment, working directory, user, size of the terminal. File descriptors for standard input, output and error, and further files |
| ← init | `started` or `error` | Process ID and, if requested, the terminal |
| → init | `signal` | A signal for the process group of the program |
| ← init | `exited` | Exit status |

- A message consists of its length and a JSON object. File descriptors are attached to it with `SCM_RIGHTS`.
- The program is the leader of a new session and process group. It starts with the default behavior for all signals.
- If the connection is closed before the program has ended, the init process ends the process group: first with
  `SIGTERM`, and after two seconds with `SIGKILL`. A client that has crashed does not leave its program behind.
- The init process looks up the program in the `PATH` of the program, because it sees the same files.
- The init process collects all ended processes in its PID namespace, including those whose parents have ended. For
  this, it calls `wait4` for any child. This must not happen while a program is being started, because the Go standard
  library waits for the new process itself if the start fails. A lock ensures this.

## Joining a session

`pallium exec` runs a program in a session that already exists:

1. The front end connects to the socket `control` in the directory of the session. Only the user can access it.
2. It sends the index of the set and a file descriptor for its own PID namespace.
3. The supervisor checks that the client has the same user and the same PID namespace as itself. Programs in a set are
   in another PID namespace. Without root privileges on the host, they cannot get a file descriptor for that of the
   host. So they cannot leave their set in this way, even if they can access the socket.
4. The supervisor passes the connection on to the init process and has no more part in it.
5. The front end starts the program with the messages from the previous section.

The owner of a session can also use other tools, for example
`nsenter --target <pid of an init process> --user --net --mount`.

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
- The main thread of a Go program never ends. `Do` does not use it, because it would keep the namespace alive.

## Mounts

The init process does the following in its mount namespace:

1. It sets the propagation of all mounts to `slave`. New mounts on the host still appear in the namespace, for example a
   USB drive, but the host does not see those of the namespace.
2. It mounts an overlay on `/etc`. The lower layer is the `/etc` of the host. The changes are stored in the directory of
   the session.
3. It replaces the files in `/etc` that the configuration contains, such as `resolv.conf`.
4. It mounts `/proc` for the new PID namespace.
5. It opens the sources of the mounts in the configuration.
6. It covers the runtime directory of pallium with an empty file system, so that programs cannot see the state of the
   sessions.
7. It carries out the mounts.

The overlay is the reason that every set has its own `/etc/resolv.conf`. A bind mount of this single file would not be
enough: it disappears when a program on the host replaces the file, as NetworkManager does. On many systems, the file is
a symbolic link to a file outside of `/etc`. pallium always replaces the file instead of writing to it, because with
root privileges, it would otherwise change the file of the host. Without root privileges, the changed files belong to
the user, so programs can change them as well. This affects only their own set.

A mount has a source, a target, a type and options. It is a recursive bind mount if it has no type. Missing targets are
created, also in directories of the host if nothing is mounted there. All sources are opened before the first mount, so
a mount never hides the source of another. Sources can be *in* the runtime directory. If a source contains the whole
runtime directory, as `/run` does, the runtime directory remains hidden at the target, too.

A new file system for the root directory needs an additional step, because it does not take effect for processes that
are already running. The init process mounts it elsewhere and then exchanges it for the old one with `pivot_root`. The
old root directory is only detached after all other mounts, because it contains their sources.

## Terminal and signals

If standard input, output and error of the front end are all terminals, the program gets a new pseudoterminal:

- The init process creates it, so that its name is valid in the namespaces, and sends the controlling side to the front
  end.
- The front end puts the terminal of the user into raw mode and copies the data in both directions. Special keys such as
  Ctrl+C have their effect in the new terminal.
- When the size of the window changes, the front end changes the size of the new terminal.
- The front end restores the mode of the terminal on every way out.

Otherwise, the program gets the files of the front end directly, for example if the output goes to another program. In
both cases, the terminal of the user is not the controlling terminal of the program, so the program cannot type commands
into it.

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

The supervisor and its helpers have no controlling terminal. Their questions, for example for the password of an SSH
key, have to be asked by the front end.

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
| `SIGKILL` to the supervisor | The kernel closes the connections to the init processes and sends them and the helpers `SIGKILL` (`PR_SET_PDEATHSIG`). Processes, namespaces and their interfaces disappear. Only files, changes to the network of the host and processes that a helper has started on the host remain |

At the end of a session, the init process sends `SIGTERM` to all processes in its PID namespace, and `SIGKILL` if some
of them still run after two seconds. It tells the front end how the program has ended, and then ends itself. The kernel
would kill any remaining process.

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

Root of a set can also remove the mounts of the init process. What they have covered becomes visible again: the `/proc`
of the host and the state of the sessions. Only a [new root directory](#mounts) prevents this, because nothing is below
it. Without one, all programs can access the files of the user on the host anyway.

With root privileges, programs that run as root are not confined by any of this: they are root of the host.

The isolation of the file system and restrictions of system calls are the task of the sandbox, not of the namespaces.

## Packages

| Package | Content |
|---|---|
| `internal/reexec` | Hidden commands: starting pallium again in another role |
| `internal/ipc` | Messages with file descriptors over Unix sockets |
| `internal/sysutil` | Cleanup, processes in the background, external programs, kernel parameters |
| `internal/supervisor` | Both sides of the connection between front end and supervisor |
| `internal/netns` | Sets of namespaces, the init process, mounts, starting programs and joining sessions |
| `internal/terminal` | Pseudoterminals, raw mode, copying between two terminals |
| `internal/dns` | Reading and writing `resolv.conf` |

## Rules for new code

- Do not call `unshare` or `setns` directly. Use `netns.Create` and `Namespace.Do`.
- Do not use `netlink.NewHandleAt`, or functions of other libraries that switch to a namespace and back. They ignore
  that the way back can fail, and the scheduler would use the thread for something else. Create the handle in
  `Namespace.Do`.
- Do not set `Pdeathsig` without `sysutil.Start`.
- Do not call `signal.Ignore` in a process that starts programs, because they would inherit it. Use `signal.Notify`.
- Register the cleanup immediately after each successful step, not at the end of the setup.
- Processes that pallium starts on the host need a time limit for their end. Use `sysutil.Start`.
