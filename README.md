# Pallium

## Linux Network and Security Sandbox

**This project is still in an early phase of development. Please expect bugs and breaking changes.**

Pallium is a Linux network and security sandbox. In contrast to many other sandboxing solutions,
pallium can provide reasonable protection against Linux kernel exploits
through the use of [gVisor](https://github.com/google/gvisor).
Pallium also supports restricting file system access and implements virtual users, allowing to isolate applications
without requiring elevated privileges.
At the same time, pallium aims to be an alternative to tools like
[proxychains-ng](https://github.com/rofl0r/proxychains-ng), while providing support for more protocols and use cases by
enabling bridging (e.g. for traffic of virtual machines) and leveraging network namespaces to prevent leaks more
reliably.

Regarding networking, pallium currently supports the following types of network hops natively:

* OpenVPN
* SOCKS
    * Tor
    * SSH
* HTTP (`CONNECT` method)
* WireGuard
* PPP (PPPoE)

Other hops that are not explicitly supported, such as OpenConnect, can be easily
[scripted](/doc/overview.md#script) (see [extra/scripts](/extra/scripts)).

Pallium's goal is to be easily extensible by anything that supports routing through a network interface.

This document only summarizes pallium's capabilities. Please refer to [the overview](/doc/overview.md),
[some examples](/doc/examples.md), or [the FAQ](/doc/FAQ.md) for a more detailed overview and specific use cases
for pallium. The overview also contains [a list of its limitations](/doc/overview.md#limitations).


## Installation

Pallium is a single executable for Linux. It does not need any library, so it runs on every distribution. The kernel has
to be Linux 5.11 or later, or 5.2 if you only use pallium as root. The kernel of Red Hat Enterprise Linux 8 and its
derivatives works as well, except for [gVisor](/doc/overview.md#gvisor). On Ubuntu, [an AppArmor profile](#ubuntu) is
necessary.

### Binary Download
On x64 systems, the latest pallium release can be directly downloaded and made executable as follows:
```shell
curl -O -L https://github.com/blechschmidt/pallium/releases/latest/download/pallium-x86_64-bundle-linux
chmod +x pallium-x86_64-bundle-linux
```

This file also contains Tor and gVisor, so you do not have to install them. Pallium unpacks them into `~/.cache/pallium`
(`/var/cache/pallium` when run as root) as soon as a session needs them. The Tor in this file requires the C library of
GNU. On other distributions, such as Alpine Linux, install Tor with the package manager.

There are files for other architectures, too:

| Processor                       | Output of `uname -m` | File                                                                              |
|---------------------------------|----------------------|-----------------------------------------------------------------------------------|
| x64                             | `x86_64`             | `pallium-x86_64-bundle-linux`, or `pallium-x86_64-linux` without Tor and gVisor   |
| 64-bit ARM                      | `aarch64`            | `pallium-aarch64-bundle-linux`, or `pallium-aarch64-linux` without Tor and gVisor |
| 32-bit ARM (ARMv7)              | `armv7l`             | `pallium-armv7l-linux`                                                            |
| 32-bit x86                      | `i686`               | `pallium-i386-linux`                                                              |
| POWER8 or later (little-endian) | `ppc64le`            | `pallium-ppc64le-linux`                                                           |
| RISC-V                          | `riscv64`            | `pallium-riscv64-linux`                                                           |
| IBM Z                           | `s390x`              | `pallium-s390x-linux`                                                             |

The file `SHA256SUMS` of each release contains the checksums of all of them.

Pallium supports [build provenance attestations](https://docs.github.com/en/actions/security-guides/using-artifact-attestations-to-establish-provenance-for-builds#verifying-artifact-attestations-with-the-github-cli)
since v0.1.0-alpha4.
To verify the authenticity of the binary, you can use the [GitHub CLI](https://cli.github.com/):
```shell
gh attestation verify pallium-x86_64-bundle-linux --owner blechschmidt --signer-workflow blechschmidt/pallium/.github/workflows/deploy.yml
```

This ensures that the binary was built by the GitHub Actions CI/CD workflow from the code in the repository and has not
been tampered with. You can also [build the same file yourself](#building) and compare it.

### Automated Installation
Having cloned pallium, it can be installed using the included installation script:

```shell
sudo ./install.sh
```

The installation script needs to be run as root. It compiles pallium and installs it as `/usr/local/bin/pallium`. For
this, it downloads Go temporarily if it is not installed. The script also tries to automatically install the
dependencies for the most common use cases of pallium: Tor and gVisor. It uses your package manager for Tor and for
other programs that the script needs. On Arch Linux, this includes an upgrade of the whole system. For security reasons,
you will be asked to confirm each installation step.

| Option                | Effect                                                                                                                                                            |
|-----------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `--noconfirm`         | The script does not ask any questions.                                                                                                                            |
| `--dependencies-only` | Installs only Tor and gVisor.                                                                                                                                     |
| `--no-dependencies`   | Installs only pallium.                                                                                                                                            |
| `--test-dependencies` | Also installs what the [integration tests](/test/README.md) need: Go and QEMU.                                                                                    |
| `--binary`            | Downloads the latest release and verifies its checksum, instead of compiling pallium. This also works without root privileges, with the directory `~/.local/bin`. |

The following command removes what the script has installed, but neither the packages of your distribution nor the
profiles in `/etc/pallium`:

```shell
sudo rm -rf /usr/local/bin/pallium /usr/local/lib/pallium /var/cache/pallium /etc/bash_completion.d/pallium /etc/apparmor.d/pallium
```

If you have used the option `--binary` without root privileges, delete `~/.local/bin/pallium` and `~/.cache/pallium`. With
the option `--test-dependencies`, the script has also created `/usr/local/go` and the links `/usr/local/bin/go` and
`/usr/local/bin/gofmt`, unless Go was already installed.

### Manual Installation
Alternatively, pallium can be compiled by executing the following command in the project folder, which creates the
executable `dist/bin/pallium`. This requires [Go](https://go.dev/dl/) 1.21 or later, which downloads the version that
pallium needs.

```shell
CGO_ENABLED=0 go build -trimpath -o dist/bin/ ./cmd/pallium
```

Without cloning the repository, the following command compiles the latest release and installs it as
`~/go/bin/pallium`. This works for all releases after v0.1.0-alpha5.

```shell
CGO_ENABLED=0 go install github.com/blechschmidt/pallium/cmd/pallium@latest
```

With `CGO_ENABLED=0`, the executable does not depend on the C library of your computer. This is necessary for some
sandboxes, which do not contain it.

These installation methods do not require root, but you will need to manually install the dependencies listed below. For
Tor and gVisor, `sudo ./install.sh --dependencies-only` does this. pallium finds them wherever its executable is.

The following additional software is required depending on the hop chain and needs to be installed separately.

| Feature                 | Binaries                                                                                                                                   |
|-------------------------|--------------------------------------------------------------------------------------------------------------------------------------------|
| OpenVPN                 | openvpn                                                                                                                                    |
| SOCKS                   | none (or [tun2socks](https://github.com/xjasonlyu/tun2socks))                                                                              |
| Tor (SOCKS)             | tor (part of the files whose name contains `bundle`)                                                                                       |
| SSH (SOCKS)             | ssh                                                                                                                                        |
| HTTP                    | none (or [tun2socks](https://github.com/xjasonlyu/tun2socks))                                                                              |
| PPP                     | pppd                                                                                                                                       |
| OpenConnect (script)    | openconnect                                                                                                                                |
| GUI isolation           | [Xpra](https://xpra.org/), see [Windows](#windows)                                                                                         |
| Unprivileged sandboxing | none (or [slirpnetstack](https://github.com/tun2proxy/slirpnetstack) or [slirp4netns](https://github.com/rootless-containers/slirp4netns)) |
| Kernel isolation        | runsc, with the directory gvisor-bin, see [gVisor](/doc/overview.md#gvisor) (part of the files whose name contains `bundle`)               |

Nothing else is necessary. For example, pallium does not use `ip`, `nft`, `iptables` or `mount`, but configures the
kernel itself.

### Ubuntu
Since version 23.10, Ubuntu only lets programs with an AppArmor profile create user namespaces. Without a profile, only
root can use pallium there. `install.sh` creates it if you run the script as root. Otherwise, store the following text
as `/etc/apparmor.d/pallium`. Replace `/usr/local/bin/pallium` if your pallium executable has another path. Only root
should be able to change the executable, because the profile applies to every program with this path.

```
abi <abi/4.0>,
include <tunables/global>

profile pallium "/usr/local/bin/pallium" flags=(unconfined) {
  userns,

  include if exists <local/pallium>
}
```

Then load the profile, which also happens whenever the system starts:

```shell
sudo apparmor_parser --replace /etc/apparmor.d/pallium
```

### Building
The following command builds all files of a release in the directory `dist/bin`, for all architectures. It only requires
Go and Git. Name single files in order to build only these.

```shell
go run ./dist/cmd/build
```

The result only depends on the commit, but not on the computer, the directory or the installed version of Go. This
allows you to verify that a release corresponds to the source code. The version in the executable comes from Git, so use
a clone with all tags and without changes, here for the release `v1.2.3`:

```shell
git clone https://github.com/blechschmidt/pallium && cd pallium
git checkout v1.2.3
go run ./dist/cmd/build
curl -L https://github.com/blechschmidt/pallium/releases/download/v1.2.3/SHA256SUMS | diff - dist/bin/SHA256SUMS
```

[`dist/downloads.txt`](/dist/downloads.txt) determines the versions and checksums of Tor and gVisor, and that of the
compiler. To update them, change the version in the addresses and replace the checksums:

* **Tor** comes from the [expert bundle](https://download.torproject.org/tor/) of the Tor Browser. The file
  `sha256sums-signed-build.txt` in the directory of the version contains the checksums, and
  `sha256sums-signed-build.txt.asc` the signature. The Tor Project explains
  [how to verify it](https://support.torproject.org/tor-browser/getting-started/verifying-tor-browser/).
* **gVisor** publishes SHA-512 checksums. After you have compared the file with the one that ends with `.sha512`,
  calculate the other checksum with `sha256sum`. Releases have the names on [its
  list](https://github.com/gvisor/gvisor/tags).
* **Go** shows the checksums on [its website](https://go.dev/dl/). The line `toolchain` in `go.mod` has to contain the
  same version.

`go test ./dist` checks the table. The build fails if the license of a program has changed, or if a program needs a
further library.

## CLI Usage

A pallium profile is a file in YAML or JSON format located in `~/.config/pallium/profiles` (`/etc/pallium/profiles` when
run as root). Its profile name is the file name without file extension. If there are several files with the same name,
the extension `.yml` takes precedence over `.yaml`, and both take precedence over `.json`. The file contains a
description of the hop chain to be built and instructions of what to run in the application namespace once the
connection has been established.

The examples are in JSON format. The section [File formats](./doc/overview.md#file-formats) shows what a profile looks
like in YAML format.

For a more detailed documentation on pallium's features and its configuration,
please consult [the docs](./doc/overview.md).

Pallium can also be used programmatically through its [Go package](#go-package).


## Examples

### Hardened browser
The following profile lets you run a hardened persistent browser with a shared `Downloads` folder, assuming that your
username on the host system is `you`. The use of [gVisor](https://github.com/google/gvisor) provides a reasonable
protection against Linux kernel exploits.
```json
{
  "sandbox": {
    "gvisor": true,
    "gui": true,
    "audio": true,
    "virtuser": "browser",
    "paths": {
      "bind": [
        ["/home/browser/Downloads", "/home/you/Downloads"]
      ]
    }
  },
  "run": {
    "command": "chromium"
  }
}
```

### Network Chaining
An example setup could look like this:

```
#################     #################     #################     #################     ################
#               #     #               #     #               #     #               # <=> #   Selected   #
# Default netns # <=> #     SOCKS     # <=> #      Tor      # <=> # OpenVPN (TCP) #     # applications #
#               #     #               #     #               #     #               # <=> # within netns #
#################     #################     #################     #################     ################
```

Each box represents a network namespace. Traffic from an application within the application namespace is first forwarded
to the OpenVPN namespace, then to the Tor namespace and finally to the SOCKS namespace, from where it is passed to the
default namespace. In each network namespace, the traffic is encapsulated accordingly. Thus, pallium acts as a
router chaining tool.

The configuration file of the above example could look like this:

```json
{
  "sandbox": {
    "virtuser": "janedoe",
    "gui": true,
    "audio": true
  },
  "network":{
    "chain": [
      {
        "type": "socks",
        "address": "10.8.0.3:1080",
        "username": "jane.doe",
        "password": "pass1234"
      },
      {
        "type": "tor"
      },
      {
        "type": "openvpn",
        "config": "/path/to/conf.ovpn"
      }
    ]
  },
  "run": {
    "command": "firefox"
  }
}
```

Behind the scenes, pallium first creates a network namespace for the SOCKS proxy. A tunnel from this namespace to the
default namespace is then created through a [Virtual Ethernet (veth)](https://man7.org/linux/man-pages/man4/veth.4.html)
device and all traffic inside the namespace is routed through the default namespace. In addition, the namespace gets a
TUN device. Everything that is sent to this device is passed on to the SOCKS proxy by a part of pallium. \
Next, a second namespace is created. Its traffic is routed through the TUN device of the previous one. Tor runs in this
namespace and thus uses the SOCKS proxy without knowing about it. As Tor is a SOCKS proxy itself, the traffic of the
next namespace is passed on to it in the same way. \
Following the pattern, a namespace for OpenVPN is created before creating the application namespace. \
As a result, when initiating a connection, outgoing traffic first goes to the OpenVPN interface, where it is encrypted
and forwarded to the OpenVPN server. The traffic to the VPN server is then routed through the Tor namespace, thus Tor
will attempt to establish a connection to the VPN server. This connection is in turn routed through the SOCKS server.
This means that the OpenVPN server will only see the Tor exit node IP address but not your origin IP address, while the
SOCKS server will only see the Tor entry node IP address, and any endpoint you connect to from the application namespace
will only see the IP address of the OpenVPN server.

The `virtuser` specification inside `sandbox` indicates that a virtual user named `janedoe` is to be created and used.
For more information on virtual users, please refer to [the overview](/doc/overview.md).


## CLI

Having installed pallium, it supports a range of commands. `pallium --help` lists them, and `pallium <command> --help`
explains the arguments of a command. The option `--loglevel` in front of the command determines which messages are shown
(`DEBUG`, `INFO`, `WARNING`, `ERROR` or `CRITICAL`), for example `pallium --loglevel WARNING run my_profile`.

A profile is selected by its name. An argument that contains a slash is the path of a file instead, such as
`./my_profile.yml`.

### run

Assuming unprivileged mode, `pallium run my_profile` sets up the namespaces according to the configuration and executes
the command defined in the `run` object in the configuration file at `~/.config/pallium/profiles/my_profile.yml` (or
`.yaml` or `.json`) inside the application namespace. In case no `run` property is specified, pallium will run the
default shell as defined by the `$SHELL` environment variable. The namespaces will live as long as the command executed
by `run` is running. We refer to one running set of namespaces as a session.

A new session of a profile that already has a session running can be started by specifying `--new-session` after `run`.
The first session obtains index 0, the second session obtains index 1, and so on. Subcommands working with sessions,
such as `shell` etc., support the `-s` parameter to specify the session index. If the session index is not specified,
session 0 is assumed.

Additionally, a `--quiet` argument is supported, which turns off the output regarding connection establishment as
produced by the helper tools. With `--pid-file <file>`, pallium writes the process ID of the first process in the
application namespace to a file. Tools such as `nsenter` can use it.

### shell

`pallium shell my_profile` opens a shell (as defined by the `$SHELL` environment variable) inside the last network
namespace. This command supports the `--one-shot` argument, which causes a new session to be created for the shell.
Otherwise, the shell is started in an existing session. Additionally, a `--root` argument is supported, in which case
the shell is started as the root user. Depending on whether pallium is run with superuser privileges or without
privileges, this is either real root or fake root, i.e. a user-mapped UID and GID of 0 inside the unprivileged user
namespace.

For debugging purposes, you can also specify the network namespace index using `--namespace`. The namespace of the first
hop has the index 0, and negative numbers count from the end, so -1 is the namespace of the applications. Note that only
this last namespace belongs to the sandbox. Programs in the other ones can access all of your files, and never run on
gVisor.

The options `--quiet` and `--pid-file` work as in `run`.

### exec

`pallium exec my_profile <command>` works similar to `pallium shell my_profile`, except that it executes the command
following the profile name instead of opening a shell. The command consists of all arguments following the profile name,
so the options of pallium have to precede it.

`shell` and `exec` also accept the profile itself instead of its name, as a JSON object or through standard input, where
it can be in JSON or YAML format. In this case, they always create a new session:

```shell
pallium exec '{"network": {"chain": [{"type": "tor"}]}}' curl https://check.torproject.org/api/ip
generate-profile | pallium shell -
```

If the profile comes from standard input, the program in the session uses the terminal as its standard input. Other
users of the system can see the arguments of a running program, so a profile with a password should not be one of them.

### stop

`pallium stop my_profile` stops a session and terminates all programs inside the session. It returns when nothing is
left of the session.

### cp
`pallium cp --from my_profile /file/in/sandbox.txt /file/on/host.txt` copies a file from within the `my_profile` sandbox
to the host. The command supports recursive copying of directories through the `-r` flag.
With `pallium cp --from sandbox1 /file/in/sandbox1.txt --to sandbox2 /file/in/sandbox2.txt`, a file can be
copied between sandboxes. Without `--from` or `--to`, the respective arguments refer to paths on the host.

The profiles must have a running session. The parameter `-s` selects the session of both profiles. Relative paths in a
sandbox start in its root directory. If the destination is an existing directory, the copy is created in this directory.

`cp` copies the file that a symbolic link refers to, while `mv` moves the link itself. A link in a sandbox never leads
to a file outside of this sandbox. New files belong to the user who runs pallium. They have the permissions of the
original files, apart from those that the umask removes, and without the set-user-ID and set-group-ID bits.

If root has started the session, but its programs run as [another user](/doc/overview.md#real-users), pallium uses the
files in the sandbox with the permissions of this user, to whom new files in the sandbox then belong.

`cp` overwrites existing files, but `cp -r` does not write to an existing copy of a directory. If you interrupt it, or
if an error occurs, the copy is incomplete, and a file that existed before can still contain a part of its old content.
Access to the files of a sandbox requires Linux 5.6 or later.

### mv
The `pallium mv` command works analogously to the copy command but moves files and directories instead of copying them.
It deletes the original only after everything has been copied. If you interrupt it, nothing is left of an incomplete
copy, unless you press Ctrl+C a second time. The new files have all permissions of the original ones, because the umask
does not apply.

### list

`pallium list` shows all profiles in the profile directory with the indexes of their running sessions.

### debug

`pallium debug` describes the system: the version of pallium, the kernel, the directories, the settings for namespaces,
the external programs and all running sessions. Please add this information to bug reports.

`pallium debug --pyshell` opens a console with the following commands. It also reads them from standard input if that is
not a terminal.

| Command                          | Purpose                                                                                                   |
|----------------------------------|-----------------------------------------------------------------------------------------------------------|
| `system`                         | Shows the same as `pallium debug`                                                                         |
| `profiles`                       | Lists all profiles, and the mistakes in them                                                              |
| `profile <config>`               | Shows how pallium interprets a profile, with all defaults but without passwords and arguments of programs |
| `session <config> [<index>]`     | Shows the processes and namespaces of a session                                                           |
| `capture <config> [<directory>]` | Runs a profile and records the packets on each of its network links in files for `tcpdump` and Wireshark  |
| `help`, `exit`                   | Lists the commands, or leaves the console                                                                 |

The console only knows these commands and cannot run any code. If you want to control pallium with a program, use its
[Go package](#go-package).

### licenses

`pallium licenses` shows the licenses of all software that pallium contains.

### Exit status

| Status          | Meaning                                                                              |
|-----------------|--------------------------------------------------------------------------------------|
| 1               | pallium could not do what it was asked to do. The error message contains the reason. |
| 2               | The arguments are wrong.                                                             |
| 130             | Ctrl+C or `pallium stop` has interrupted pallium.                                    |
| any other value | The exit status of the program that `run`, `shell` or `exec` has started             |

If a signal terminates this program, the exit status is 128 plus the number of the signal, as in a shell.

### Completion

Bash can complete the commands, their options and the names of the profiles with the file
[extra/completions/bash/pallium](/extra/completions/bash/pallium). Copy it to
`~/.local/share/bash-completion/completions/`, or to `/usr/share/bash-completion/completions/` for all users.


## Go package

Go programs can use the package [`pkg/pallium`](/pkg/pallium) to start sessions and to run programs in them. This one asks
the Tor Project for its IP address:

```go
package main

import (
	"context"
	"log"
	"os"

	"github.com/blechschmidt/pallium/pkg/pallium"
)

func main() {
	pallium.Init() // This has to be the first call, because the package starts the program again to create namespaces.

	ctx := context.Background()
	profile, err := pallium.ParseProfile([]byte(`{"chain": [{"type": "tor"}]}`))
	if err != nil {
		log.Fatal(err)
	}
	session, err := profile.Start(ctx, pallium.SessionOptions{})
	if err != nil {
		log.Fatal(err)
	}
	defer session.Stop()

	cmd := session.Command(ctx, "curl", "https://check.torproject.org/api/ip")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		log.Print(err)
	}
}
```

`Command` returns the type `exec.Cmd` of the standard library. The session ends when the program stops it, and also if the
program crashes. A profile can also be in YAML format, consist of Go types or come from a file, and a program can use
sessions that `pallium run` has started. The program in [`examples/tor`](/examples/tor/main.go) runs some of its own
functions in a session.

The first of the following commands shows what the package offers. The types that describe a profile come from internal
packages, so the other two show the fields of such types:

```shell
go doc -all github.com/blechschmidt/pallium/pkg/pallium
go doc github.com/blechschmidt/pallium/internal/config.Network
go doc github.com/blechschmidt/pallium/internal/hops.Tor
```


## Demo

![screen capture](https://cysec.biz/projects/pallium/compressed.gif)

The above demo illustrates the functionality of the `run` and `shell` commands. Inside a normal shell, we use the API of
the Tor Project to confirm that the network traffic is currently not routed through Tor. After displaying the
configuration file of the pallium profile called `demo`, we use the `run` command, which creates a pallium session and
launches a shell inside. Inside the session, we use `curl` again to confirm that the traffic is now routed through Tor.
In a second shell spawned by `tmux`, we demonstrate the use of the `shell` command, spawning a bash inside the session
running on the left side. You can see that upon running `curl` inside the session in the right `tmux` panel, the
connection establishment is logged on the left side. The recording is from a former version. pallium now only logs
connections if you start it with `pallium --loglevel DEBUG run demo`, because the messages would disturb other programs
in the terminal.

## GUI Commands and Audio

Without a [sandbox](/doc/overview.md#sandbox), programs in a session can use your screen and your speakers like all other
programs that you start. In a sandbox, they usually have no access, for example because they run as another user or do
not see the files of the host. Two properties of the object `sandbox` give it back to them:

```json
{
  "sandbox": {
    "virtuser": "browser",
    "gui": true,
    "audio": true
  },
  "run": {
    "command": "firefox"
  }
}
```

If you start pallium with `sudo`, it uses the screen and the sound server of the user who has called `sudo`.

### Windows

With `"gui": true`, the programs get an X11 server of their own, which [Xpra](https://xpra.org/) provides. Their windows
appear on your screen among all others, with `(pallium)` in the title. The programs see neither your other windows nor
what you type into them. Xpra has to be installed (version 3 or later), and `DISPLAY` must contain the address of an
X11 server. In a Wayland session, this is usually Xwayland. The server can also be on another computer, for example with
`ssh -X`. In this case, you need the property even without a sandbox, because the session has a network of its own.

Some things are still shared:

- **The clipboard.** Programs in the session can read what you have copied elsewhere, and the other way round. To prevent
  this, add the line `clipboard = no` to `~/.config/xpra/xpra.conf`. pallium takes this configuration of Xpra into account,
  except for options that would weaken the isolation, start further programs, or draw the windows with OpenGL.
- **The screen itself.** A window can look like that of another program, or cover the whole screen without a title.

AppArmor can prevent single programs from showing windows in a session, with any value of the property and also without it.
They end with a message such as `Failed to open display`. This concerns programs that have an AppArmor profile of their
own: it only permits connections to an X11 server whose socket is in the file system of the program, but a session has
another one. On Ubuntu 24.04, examples are Evince and [Transmission](/doc/examples.md#running-a-bittorrent-client-behind-a-vpn).

With `"gui": "expose"`, the programs use your X11 server directly. This does not need Xpra, starts faster and permits
hardware acceleration, but there is no isolation: the programs can record everything on your screen and everything that
you type, and they can control your other windows. Only use it for programs that you trust.

### Sound

With `"audio": true`, the programs can use your PulseAudio daemon. PipeWire also works if its service for PulseAudio is
running, which is usual. pallium passes on only what is necessary for sound. For example, the programs cannot load
modules into the daemon. However, they can do everything that concerns sound:

- They can record, both with your microphone and what other programs play.
- They can change the volume and other settings of your devices, and see which programs use sound.

If the daemon is not at the usual place, set the environment variable `PULSE_SERVER` before you start pallium. This can
also be the address of a daemon on another computer.

A session does not start if a program or server is missing that it needs for one of these properties. The error message
says what it is.


## Security
First of all, **do not set the SUID bit on pallium binaries**. Pallium is not meant to be a SUID executable.

You are responsible for keeping secrets inside pallium configuration files safe by ensuring that only authorized users
may read the files.

Pallium will not magically anonymize your traffic. Applications and virtual machines routing their traffic through the
configured cascade may expose sensitive information, such as installation identifiers or hardware fingerprints. In
particular, running a normal web browser through Tor inside the application namespace is **not an alternative to the Tor
Browser**. Furthermore, **custom chains are not an alternative to Tor**.

Be aware that pallium, by default, only makes use of network namespace isolation.
This particularly affects GUI programs that detect running program instances and perform actions in these instances.
As an example, consider a web browser running normally as your main user in the default network namespace.
When you then instruct the browser to open a URL from a pallium profile that is running as your main user as well,
it will likely open that URL inside the instance running in the default network namespace.
To overcome this problem, you can make use of [virtual users](/doc/overview.md#virtual-users) or, with root privileges, of
[another real user](/doc/overview.md#real-users).
