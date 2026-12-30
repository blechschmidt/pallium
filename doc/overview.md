# Profiles

Pallium profiles are files in YAML or JSON format located in `~/.config/pallium/profiles/`. When run as root, the
profile folder is `/etc/pallium/profiles/` instead. The name of a profile is its file name without its file extension,
which is `.yml`, `.yaml` or `.json`, see [File formats](#file-formats).

Profiles support the `run` operation, which launches a session. When a session is launched,
the chain is built and applications can be run inside that session.
For chains with Tor hops this means that one session corresponds to one Tor circuit.

A profile consists of the following properties. All of them are optional, so `{}` is a complete profile:

| Name | Value |
|---|---|
| network | Object that describes the connection to the [network](#network), including the [chain](#chain-definition). |
| sandbox | Object that restricts what the programs can access, see [Sandbox](#sandbox). |
| run | Object with the command that `pallium run` executes, see [Commands](#commands). |
| chain | The chain. This is a short form for profiles without the property `network`. |

If a profile contains an unknown property or an invalid value, pallium reports all mistakes and does not start a session.
Otherwise, a misspelled property could result in a session that protects you less than you expect.

A profile can contain passwords. Make sure in this case that no other user can read the file, for example with
`chmod 600 ~/.config/pallium/profiles/my_profile.yml`.

## File formats

The extension of a file determines its format: `.yml` and `.yaml` stand for YAML, and `.json` stands for JSON. The
examples in this documentation are in JSON format. The properties are the same in both formats, so every profile can be
written in YAML as well, which needs fewer brackets and quotes and permits comments:

```yaml
# The browser connects to the proxy through Tor.
network:
  chain:
    - type: tor
    - type: socks
      address: 192.0.2.1:1080
      username: jane.doe
      password: '#1234' # Without the quotes, this would be a comment.
run:
  command: firefox
```

This is the same profile in JSON format:

```json
{
  "network": {
    "chain": [
      {"type": "tor"},
      {"type": "socks", "address": "192.0.2.1:1080", "username": "jane.doe", "password": "#1234"}
    ]
  },
  "run": {"command": "firefox"}
}
```

YAML also permits the syntax of JSON. To convert a profile, it is therefore enough to rename `my_profile.json` to
`my_profile.yml`. Afterwards, you can add comments and remove quotes and brackets step by step.

If there are several files for a profile, only one of them has an effect: `my_profile.yml` takes precedence over
`my_profile.yaml`, and both take precedence over `my_profile.json`. When a session starts, pallium tells you which files
it ignores. The sessions belong to the name of the profile. If you convert the file to another format while a session is
running, commands such as `pallium stop my_profile` therefore still find it.

A profile from standard input, or from a file with another extension, is in JSON format if it starts with `{`, and
otherwise in YAML format.

In YAML files, pay attention to the following rules:

* A string needs quotes if it looks like a number, `true`, `false` or `null`, for example the password `"123456"`. Other
  words, such as `yes` and `no`, are always strings.
* A string also needs quotes if it contains a space after a colon or in front of `#`, or if it starts with a special
  character such as `#`, `*`, `&`, `!`, `%`, `@`, `[` or `{`, for example the address `"[2001:db8::1]:1080"`. Inside
  `[ ]` and `{ }`, the same applies to a string that contains a comma, a bracket or a brace.
* For passwords, single quotes are the best choice, because every character between them stands for itself. Only the
  single quote has to be doubled, as in `'it''s'`. Between double quotes, a backslash has the same meaning as in JSON.
* Every property needs a value. If there is nothing or only a comment, this is an error, because it is usually a
  mistake. An object without properties is `{}`, and an array without elements is `[]`.
* Numbers have the format of JSON. The meaning of others, such as `010`, `0x1F` and `1_000`, depends on the version of
  YAML, so they are an error.
* A part of a profile that has an anchor such as `&proxy` can be used again with the alias `*proxy`. The key `<<` adds
  the properties of another object, as in `<<: *proxy`, unless the object has them itself.
* A file contains a single document.

## Chain definition

The chain of hops is defined using the `chain` property of the object [`network`](#network). The first hop uses the
network of the host, and each of the others uses the hop before it. The traffic of the programs therefore enters the
chain at the last hop. The property is an array of objects, where each object has a `type`
property that specifies the type of hop as a string. Currently, the following types are supported:

* OpenVPN
* SOCKS
    * Tor
    * SSH
* HTTP (`CONNECT` method)
* WireGuard
* PPP, for another connection to your internet provider with PPPoE
* [Script](#script), for a VPN that pallium does not support itself, such as OpenConnect
* [Dummy](#access-to-the-host), which does nothing except for setting a DNS server

### General properties for hops

All hops support the following properties:

| Name | Value |
|---|---|
| dns | Array of the [DNS servers](#dns-servers) behind this hop, such as `["9.9.9.9"]`. It replaces the servers that the hop provides itself. |
| quiet | If set to `true`, there are no messages about this hop, neither the output of its programs nor problems with its server. You still see why it has failed, and questions to you. By default, the option `--quiet` of the command line has this effect. |

### DNS servers

The programs in a session use the DNS servers of the last hop. OpenVPN, WireGuard, Tor and PPP provide servers, whereas
SOCKS, HTTP and SSH do not. For these, set the property `dns`, because the programs cannot look up any names otherwise:

```json
{
  "network": {
    "chain": [{"type": "socks", "address": "192.0.2.1:1080", "dns": ["9.9.9.9", "2620:fe::fe"]}]
  }
}
```

The queries pass through the chain like all other traffic. HTTP, SSH and version 4 of SOCKS only support TCP. If the
chain contains one of them, pallium asks the servers behind it over TCP. Programs do not notice this: they find a server
in `/etc/resolv.conf` that belongs to the session and passes their queries on.

With the prefix `tcp://`, pallium always does this, for example `"dns": ["tcp://9.9.9.9"]`. This is necessary if a
server for SOCKS 5 does not support UDP, as is the case with many of them. Only with the prefix, a DNS server can have
another port than 53, for example `tcp://192.0.2.7:5353`.

An empty array means that the programs have no DNS server.

The first hop itself, and programs in a session without any hops, use the DNS servers of the host. pallium reads them
only once, when the session starts. If they change later, for example because you connect your computer with another
network, start the session again.

Services of the host that look up names, such as systemd-resolved, nscd or Avahi, are not available in a session,
because they would not use the chain. This also applies to names that only they know, for example `printer.local`.
However, programs can still reach some of these services over D-Bus. For example, the queries of `resolvectl` do not go
through the chain.

### OpenVPN

| Name | Value |
|---|---|
| **type** | `openvpn` |
| **config** | Path of the configuration file of the client. |
| username | Username for the server. |
| password | Password for the server. |
| openvpn_path | Path of the program `openvpn`. |
| timeout | Number of seconds after which `openvpn` must be connected with the server. The default is 60. The time that you need to answer questions does not count. |

The hop uses the program `openvpn`, whose messages you see until it is connected. If the connection is interrupted later,
`openvpn` restores it. In the meantime, the traffic is blocked.

If the server requires a username or a password that is neither in the profile nor in the configuration file, pallium asks
you in the terminal. The same applies to the passphrase of a key and to a one-time password (option `static-challenge`).
This is not possible without a terminal, for example in a profile that you start from a menu. If you need a one-time
password, write the username and the password into the profile or enter them, too. `openvpn` cannot ask for it if they are
in a file that the option `auth-user-pass` names.

Whether programs can use IPv4, IPv6 or both depends on the server, and also whether there is a DNS server. Search
domains of the server have no effect. If the VPN does not lead to the internet, see [Kill switch](#kill-switch).
Programs cannot reach the address of the VPN server itself, because the way there does not lead through the VPN. If this
is necessary, use another address of the server, such as the one that it has within the VPN.

Behind a hop that does not support UDP, such as Tor, the server has to accept connections over TCP. The configuration file
then contains `proto tcp`.

Some options in the file have no effect in a session: `daemon`, `management`, `user` and `group` without root privileges,
and the scripts `update-resolv-conf` and `update-systemd-resolved`, because pallium takes care of the DNS servers itself.
Other scripts can only change the namespaces of the hop. Relative paths in the file refer to the directory in which you
start pallium, unless the file contains the option `cd`. Other files that it names must not be directly in `/run`, but can
be in its subdirectories.

### SOCKS

| Name           | Value                                                                                                                                      |
|----------------|--------------------------------------------------------------------------------------------------------------------------------------------|
| **type**       | `socks`                                                                                                                                    |
| **address**    | IP address and port of the server, such as `192.0.2.1:1080`. Without a port, it is 1080.                                                   |
| version        | Version of the protocol: `5` (default) or `4`. With version 4, there is neither IPv6 nor UDP nor a password.                               |
| username       | Username for server authentication.                                                                                                        |
| password       | Password for server authentication.                                                                                                        |
| tun2socks_path | Path of the program [tun2socks](https://github.com/xjasonlyu/tun2socks). It then connects to the server in place of the client in pallium. |

pallium contains a client for SOCKS and HTTP proxies, so no other program is necessary. Version 5 of SOCKS supports TCP
and UDP. If the server does not support UDP, programs get an error at once.

A server on the same computer can only be used if it does not listen at a loopback address such as `127.0.0.1`, see
[Access to the host](#access-to-the-host).

### HTTP

| Name           | Value                                                                                       |
|----------------|---------------------------------------------------------------------------------------------|
| **type**       | `http`                                                                                      |
| **address**    | IP address and port of the server, such as `192.0.2.1:3128`. Without a port, it is 3128.    |
| username       | Username for server authentication.                                                         |
| password       | Password for server authentication.                                                         |
| tun2socks_path | See [SOCKS](#socks).                                                                        |

The server must permit the method `CONNECT` for all ports that the programs use. Many servers do so only for port 443.
UDP is not possible.

### SSH

| Name | Value |
|---|---|
| **type** | `ssh` |
| **destination** | The server in the form `[user@]host`, or its name in your configuration of `ssh`. |
| ssh_args | Array of arguments for `ssh`, such as `["-p", "2222"]`. |
| user | As root: the user of the host who runs `ssh`, with their own configuration and keys. By default, this is root. Without root privileges, it is always your own user. |
| timeout | Number of seconds after which `ssh` must be connected with the server. The default is 30. The time that you need to answer questions does not count. |

The hop uses the program `ssh`, which reads your usual configuration, keys and known servers. If it needs a password or
does not know the server yet, it asks you in the terminal. Without a terminal, for example in a profile that you start
from a menu, use a key without a passphrase or an agent.

The server opens the connections of the programs, so it has to permit TCP forwarding. UDP is not possible. `ssh` has to
stay in the foreground, so do not use its option `-f`.

If the connection is interrupted, `ssh` ends, and pallium does not start it again. The traffic is then blocked until you
start the session again. If the server simply does not answer any more, `ssh` can take many minutes to notice this. With
`"ssh_args": ["-o", "ServerAliveInterval=15"]`, it takes less than a minute.

`ssh` does not share a connection with other processes in a session, whatever your configuration says about
`ControlMaster`. Otherwise, the connection could bypass the previous hops. If the server is behind a jump host and there
is already a shared connection with that host, a hop that is not the first one fails. In this case, set `ControlPath` to
`none` for the jump host.

### Tor

| Name | Value |
|---|---|
| **type** | `tor` |
| user | As root: the user of the host who runs `tor`. By default, this is `nobody`. Without root privileges, it is always your own user. |
| tor_args | Array of arguments for `tor`, such as `["--ExitNodes", "{de}"]`. |
| tor_path | Path of the program `tor`. |
| timeout | Number of seconds after which `tor` must be connected with the Tor network. The default is 300. |
| circuit_build_timeout | Number of seconds after which `tor` starts again with other relays if it is not connected yet. The default is 60. |
| builtin_dns | If set to `false`, the hop does not provide a DNS server. |
| onion_support | If set to `false`, programs cannot connect to `.onion` names. |

The hop uses the program `tor`, but not the settings of a Tor service on your system in `/etc/tor/torrc`. Settings for
all of these programs can be in `/etc/tor/torrc-defaults`. Each session has a `tor` of its own, whose files only exist
in memory. Therefore, `tor` also chooses its first relay anew for every session.

The hop provides a DNS server that looks up names in the Tor network. It also answers queries that programs send to
other servers over UDP. Apart from that, UDP is not possible. Tor only finds the addresses of a name, but not, for
example, the mail servers of a domain. If programs need this, set another server with the property `dns`.

Services in the Tor network have names that end with `.onion`. Programs can connect to them as to any other server, but
only with the DNS server of the hop, so this does not work together with the property `dns`. Some programs refuse such
names, among them `curl`. In Firefox, set `network.dns.blockDotOnion` to `false` on the page `about:config`.

### WireGuard

| Name | Value |
|---|---|
| **type** | `wireguard` |
| **config** | Path of the configuration file, in the format of `wg-quick`. |

The hop uses the implementation of WireGuard in the Linux kernel, so no other program is necessary. This also works
without root privileges.

The file has the same meaning as for `wg-quick`. There can be several peers, whose `Endpoint` is an address or a name. If
the hop is the first one, the host looks up this name, otherwise the DNS servers of the previous hop do so. The settings
`DNS`, `PresharedKey` and `PersistentKeepalive` are optional. If `AllowedIPs` does not contain all addresses, see
[Kill switch](#kill-switch).

pallium does not execute the commands in a file, such as those in `PostUp`. `Table`, `SaveConfig` and search domains in
`DNS` have no effect either. A message says which settings are concerned.

WireGuard does not tell whether a server answers. Therefore, a session also starts if nobody can reach the server.

### PPP

| Name | Value |
|---|---|
| **type** | `ppp` |
| provider | Name of the file in `/etc/ppp/peers` with the options for the connection. The default is `provider`. |
| device | Name of the network interface to which the modem is connected. By default, it is the one in the file. |
| timeout | Number of seconds after which the connection must exist. The default is 60. |

If your computer connects to the internet with PPPoE itself, for example through a DSL modem, a session can have a
connection of its own. Some providers permit several at the same time, and each of them has another IP address. Programs
in the session then have a different address from those outside:

```json
{
  "network": {
    "chain": [{"type": "ppp"}]
  }
}
```

The hop uses the program `pppd` and its files in `/etc/ppp`. Create them first, for example with `pppoeconf`, so that
the command `pppd call provider`, or `pon` for short, builds a connection without pallium. If the host is already
connected, its connection remains as it is. As on the host, `pppd` also starts the scripts in `/etc/ppp`, for example those
in the directory `ip-up.d`. They are root and can change files of the host, so check whether they are suitable for an
additional connection.

This hop requires root privileges, and must be the first one of the chain. Programs can only use IPv4. If the connection
ends, their traffic is blocked. With the option `persist` in the file of the provider, `pppd` then connects again.

### Script

| Name | Value |
|---|---|
| **type** | `script` |
| **path** | Path of a program, or an array with a program and its arguments. |
| interface | Name of the network interface that the program sets up. The default is `tun0`. |

With this hop, you can use a VPN that pallium does not support itself. The program creates the network interface of the
tunnel and sets its addresses and routes. This only concerns the network of the hop, not that of the host. The program is
root there, even if you start pallium without root privileges.

The program gets all other properties of the hop in environment variables. Their names begin with `PALLIUM_SCRIPT_`, and
the name of the property follows in upper case. `PALLIUM_SCRIPT_INTERFACE` always contains the name of the network
interface. For example, the script [extra/scripts/openconnect](/extra/scripts/openconnect) starts the client
`openconnect`, which supports Cisco AnyConnect and other protocols, with `$PALLIUM_SCRIPT_DESTINATION` and
`$PALLIUM_SCRIPT_USERNAME`:

```json
{
  "network": {
    "chain": [{
      "type": "script",
      "path": "/etc/pallium/scripts/openconnect",
      "destination": "vpn.example.com",
      "username": "john.doe"
    }]
  }
}
```

The session starts as soon as the program has ended and the network interface is ready. If the exit status is not 0, the
session does not start. The program can leave others running in the background, as `openconnect -b` does. They end with
the session.

* **Input:** The program can ask you something in the terminal, such as the password in this example. You do not see the
  question if the hop is `quiet`.
* **DNS:** The next hop and the programs of the session use the servers and search domains that are in
  `/etc/resolv.conf` at the end of the program. If it does not change the file, these are the servers of the previous
  hop. If the file changes later, for example because the VPN connects again, they use the new ones. The file of the host
  remains as it is.
* **Routes:** If the network interface does not lead to the internet, see [Kill switch](#kill-switch).
* **Files:** Changes in `/etc` and `/run` are only visible in the hop. All other files are those of the host. In `/run`,
  the program finds the sockets of services on the host, but not D-Bus.


## Network

The object `network` of a profile can contain the chain, a [bridge](#bridging) and the following properties:

| Name               | Value                                                                                                                                                                                                |
|--------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| routes             | Array of networks in CIDR notation, such as `10.0.0.0/8`. Programs can only reach these networks through the chain. They have to contain the DNS servers. By default, programs can reach everything. |
| kill_switch        | If set to `false`, traffic can bypass a hop, see [Kill switch](#kill-switch).                                                                                                                        |
| outbound_interface | Name of a network interface of the host. The first hop uses this interface, even if other programs of the host use another one. If the interface does not work, the session has no network.          |
| force_slirp        | If set to `true`, sessions with root privileges are connected with the host in the same way as [those without](#network-without-root-privileges).                                                    |
| slirp_backend      | The [network stack](#network-without-root-privileges) for sessions without root privileges: `embedded` (default), `slirpnetstack`, `slirp4netns`, or `external` for one of the last two.             |
| port_forwarding    | Makes servers in the session available on the host, see [Port forwarding](#port-forwarding).                                                                                                         |

With root privileges, start the session again if the interface in `outbound_interface` has been disconnected in the
meantime.

### Kill switch

The traffic of programs, and that of the hops behind another one, cannot bypass a hop. If a hop does not work any more,
this traffic is blocked.

Some VPNs do not lead to the internet, but only to certain networks, such as that of a company. Programs can then only
reach these networks. If they try to connect to other computers, they get an error at once.

With `"kill_switch": false`, traffic bypasses a hop that does not work any more, and everything that is not in the
networks of such a VPN bypasses the hop from the beginning. If the VPN does not provide any DNS server, programs then
use the same servers as without this hop. There is one exception: if a VPN leads to the internet, but only with IPv4,
programs cannot use IPv6, because this would reveal your address. pallium only takes into account what the VPN supports
at the start of the session. If the VPN connects again later and then lacks IPv6, this traffic bypasses it.

### Network without root privileges

Without root privileges, a session cannot use the network of the host directly. Its packets go to a small network stack
that is part of pallium. It opens the connections on behalf of the programs, like a proxy that the programs do not
notice. It supports TCP, UDP and `ping` with IPv4 and IPv6. Some details differ from a session with root privileges:

* The data rate is lower than with root privileges.
* `ping` only works if the kernel parameter `net.ipv4.ping_group_range` of the host permits it to your user. Otherwise,
  `ping` reports that a packet has been filtered.
* Protocols other than TCP, UDP and ICMP echo requests do not leave the session.

In place of the embedded network stack, you can use one of the external programs
[slirpnetstack](https://github.com/tun2proxy/slirpnetstack) and
[slirp4netns](https://github.com/rootless-containers/slirp4netns). `"slirp_backend": "external"` uses slirpnetstack if
it is installed, and slirp4netns otherwise. They cannot be combined with `outbound_interface` or a bridge.

### Port forwarding

A server in a session can only be reached from inside the session. The property `port_forwarding` makes its port
available on the host. It contains an array called `local` with strings of the form
`<protocol>://<host address>:<host port>:<session address>:<session port>`. The protocol is `tcp` or `udp`, and the
addresses are IPv4 addresses. For example, this profile runs a web server that you can open at `http://127.0.0.1:8080`:

```json
{
  "network": {
    "port_forwarding": {
      "local": ["tcp://127.0.0.1:8080:127.0.0.1:8000"]
    }
  },
  "run": {
    "command": "python3 -m http.server 8000"
  }
}
```

With `0.0.0.0` as the host address, other computers can use the port, too. For ports of the host below 1024, pallium
usually needs root privileges. The session address can also be that of a computer that is only reachable through the
chain, for example a server in the network of a VPN.

### Access to the host

Services that only listen at a loopback address of the host, such as `127.0.0.1`, cannot be reached from a session. All
other services of the host can be reached. With root privileges, this is like from any other computer in the network.
Without root privileges, the connections come from the host itself, so its firewall usually permits them, even if it
blocks other computers. If this is not desired, restrict the network of the session with `routes`.

If the only DNS server of the host listens at a loopback address, sessions without root privileges can use it
nevertheless. With root privileges, they cannot, so there is a warning. In this case, set another server with the
property `dns` of a hop. If you do not need any other hop, use one of the type `dummy`, which does nothing:

```json
{
  "network": {
    "chain": [{"type": "dummy", "dns": ["9.9.9.9"]}]
  }
}
```

## Sandbox

By default, pallium only isolates the network. The programs in a session run as you and can access all of your files. The
object `sandbox` changes this:

| Name | Value |
|---|---|
| virtuser | A [virtual user](#virtual-users), who has a home directory of their own. |
| paths | [Restrictions of the file system](#file-system). The name `files` has the same meaning. |
| user | The name of the [user of the system](#real-users) who runs the programs. This requires root privileges. |
| gvisor | If set to `true`, the programs run on the kernel of [gVisor](#gvisor) instead of that of the system. |
| unpriv_user_ns | If set to `false`, the programs cannot create [user namespaces](#user-namespaces). By default, there is only a restriction for mount namespaces, and only if `paths` [excludes files that programs could move](#excluded-files-in-available-directories). With `true`, there is none at all. |
| workdir | The directory in which programs start. (Default: the home directory of the virtual or real user in the sandbox. If there is no such user, the current directory.) |
| hostname | The name of the computer inside the session. (Default: `pallium`) |
| gui | Access to the screen, see [GUI Commands and Audio](/README.md#gui-commands-and-audio). With `true` or `"xpra"`, the programs get an X11 server of their own. With `"expose"`, they use yours. (Default: `false`) |
| audio | If set to `true`, the programs can use your PulseAudio daemon, see [GUI Commands and Audio](/README.md#gui-commands-and-audio). |

A session with one of the properties `virtuser`, `paths`, `user`, `gvisor` or `unpriv_user_ns` is a sandbox. In a
sandbox, no program can gain privileges. For example, `sudo` and `su` do not work there, not even in a shell that
`pallium shell --root` has opened. Programs also cannot use the keys that the kernel stores for you, for example those of
Kerberos. They only see the names of these keys in `/proc/keys`, unless you add this file to the
[`blacklist`](#file-system).

The programs get the environment variables of the shell in which you start pallium. If one of them contains a secret,
such as a password or an access token, remove it before you start a program that you do not trust, for example with
`env -u GITHUB_TOKEN pallium run my_profile`.

If you redirect only a part of the input and output of `pallium exec` or `pallium shell`, as in
`pallium exec my_profile program > file`, the program uses your terminal directly for the rest. A process that it leaves
behind can read what you type there later, for example a password, until the session ends. In the case of a program that
you do not trust, redirect either nothing or everything, for example with `< /dev/null 2>&1 | cat`.

A sandbox does not limit how much memory, processor time and disk space the programs use. Without [gVisor](#gvisor), it
does not protect the system from programs that exploit vulnerabilities of the Linux kernel. The programs can also use the
network, including the [services of the host](#access-to-the-host), unless you restrict it with `routes`.

### Virtual Users

A virtual user only exists inside a sandbox. The programs find their files in the home directory `/home/<name>`, and do
not see your own home directory or the files of other programs. No root privileges are necessary for this. The
[restrictions of the file system](#file-system) apply even if there is no property `paths`.

The property `virtuser` is an object with the following properties. Instead of an object, you can also specify just the
name as a string, such as `"virtuser": "johndoe"`.

| Name | Value |
|---|---|
| **name** | The name of the user. It can consist of up to 32 lower-case letters, digits, underscores and hyphens, and must not start with a digit or a hyphen. |
| skeleton | The directory whose content the home directory has at the beginning. With `false`, it is empty. The user who runs the programs must be able to read it. (Default: `/etc/skel`, without the files that this user cannot read) |

When you use a virtual user for the first time, pallium creates their home directory. It is stored at
`~/.config/pallium/virtuser/<name>/home`, or at `/etc/pallium/virtuser/<name>/home` if you run pallium as root. All
sessions with the same virtual user share it. To remove a virtual user, delete the directory
`~/.config/pallium/virtuser/<name>`.

The special name `$tmp` stands for a temporary user. The home directory `/home/tmp` is only stored in memory, and its
files are lost at the end of the session.

A virtual user has the same user ID as you, so the files in the home directory belong to you on the host. In the sandbox,
`/etc/passwd` and `/etc/group` contain nobody but the virtual user. If you are a member of several groups, programs such
as `id` therefore show only a number for the other ones. The variables `HOME`, `USER` and `LOGNAME` describe the virtual
user, and variables such as `XDG_CONFIG_HOME`, which refer to your own home directory, do not exist.

The feature makes use of unprivileged user namespaces and user namespace nesting. First, an unprivileged user namespace is
created, in which you are mapped to UID 0, to serve as an administrative user namespace. Inside this administrative user
namespace, network, mount and pid namespaces are set up to isolate everything running inside. In a second step, another
user namespace is created inside these namespaces as a child of the administrative namespace, and UID 0 is mapped back to
your UID. This ensures that code inside the child namespace cannot tamper with the configuration of the administrative
namespace, for example with the mounts.

`pallium shell --root` and `pallium exec --root` start programs in the administrative namespace, so only use them for
programs that you trust. These programs do not find any files of the virtual user by accident, such as a `.bashrc` that
another program has changed: they start in the root directory, and only get the environment variables for the terminal
and the language. The same applies if there is no virtual user, but the property `paths`.

### File System

With a virtual user or the property `paths`, programs can only access the following files:

| Path | Content |
|---|---|
| `/usr`, `/bin`, `/sbin`, `/lib`, `/lib32`, `/lib64` | The files of the host |
| `/etc` | The files of the host with the changes of the session, for example of the DNS servers. Programs cannot change them. |
| `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom`, `/dev/tty` | The devices of the host |
| `/tmp`, `/var/tmp`, `/run`, `/dev/shm` | Empty directories in memory |
| `/proc`, `/sys`, `/dev/pts`, `/dev/mqueue` | New file systems with the processes, the network interfaces, the terminals and the message queues of the session |
| `/home/<name>` | The home directory of the virtual user, if there is one |

Everything else does not exist. For example, there are no home directories, no `/var/lib`, no `/opt` and no `/mnt`. The
usual permissions apply in addition, so a program cannot read any file that you cannot read yourself. Programs also
cannot create anything next to these files and directories, for example in the root directory.

If the profile makes something in your home directory available, the home directory itself exists as well, because many
programs need it. Apart from that, it is empty, and what programs store there is lost at the end of the session.

The directories in which pallium stores your profiles, the home directories of the virtual users and downloaded programs
are never available, not even if they are in a directory that is. For root, these are `/etc/pallium` and
`/var/cache/pallium`, and for other users `~/.config/pallium` and `~/.cache/pallium`. Only a rule for exactly such a
directory or for something in it changes this. If root starts the session, this also applies to the directories of the
user who has called `sudo`, and of the one who [runs the programs](#real-users). If a profile contains `paths`, pallium
creates missing directories for the user who runs the programs, so that programs cannot put anything there.

The object `paths` changes this selection:

| Name | Value |
|---|---|
| mode | With `append`, the rules of the profile are added to the table above. With `base`, they replace it, so there is nothing at first but `/proc` and the files that describe the virtual user. (Default: `append`) |
| whitelist | Array of files and directories of the host that programs can access. |
| blacklist | Array of files and directories that programs cannot access. |
| bind | Array of pairs `[<path in the sandbox>, <path on the host>]`. They make a file or directory of the host available at another place. |
| fsmount | Array of pairs `[<path in the sandbox>, <type>]`. Each of them stands for a new file system, such as `["/scratch", "tmpfs"]` for an empty directory in memory. |

For example, this profile gives programs access to one project and to the cameras, but not to the configuration of SSH.
They also find your downloads in `/mnt`:

```json
{
  "sandbox": {
    "paths": {
      "whitelist": ["/home/you/project", "/dev/video*"],
      "blacklist": ["/etc/ssh"],
      "bind": [["/mnt", "/home/you/Downloads"]]
    }
  }
}
```

The programs can also change these files. If they should only get a copy, use [`pallium cp`](/README.md#cp) while the
session is running.

#### Patterns

The paths in `whitelist` and `blacklist` can be patterns. `*` stands for any number of characters, `?` for one, `[abc]`
for one of these characters, and `[!abc]` for any other one. Like in a shell, they do not match a dot at the beginning of
a name, so `/home/you/*` does not include hidden files. `**` stands for any number of directories, for example in
`/usr/**/test`. A path with a slash at the end only stands for a directory.

Files that do not exist when the session starts are ignored. This also means that a rule in `blacklist` has no effect on
files that appear later. It is therefore better to specify a directory than a pattern for the files in it. The same
applies to a single file that is replaced during a session, which many programs do when they save a file: the new one is
not excluded in this session.

#### Which rule applies

- A rule for a directory applies to everything in it for which there is no other rule. In this way, you can exclude a
  directory in one that is available, and the other way around.
- For the same path, a rule of the profile takes precedence over the table above.
- A rule for the path itself takes precedence over a pattern. This includes the paths in the table, and `/usr/lib`,
  `/usr/lib64` and `/usr/share`. For example, `/usr/*` in `blacklist` does not exclude them, but `/usr/share` does.
- If two rules of the profile contradict each other, pallium reports an error and does not start any program.
- If a path is a symbolic link, or contains one, the rule applies to the file to which it leads. If this file is
  excluded, it is not available under any other path either. This also applies to files in a directory that `bind` makes
  available at another place. You can still use an excluded file, or one in an excluded directory, as the source of
  `bind` itself.
- If programs can replace such a link, pallium does not start the session. Otherwise, a program could let the link
  lead to another of your files. Specify the path of the file itself instead. The only exception are links that match
  a pattern in `blacklist`: the files to which they lead are excluded as long as the links exist.
- The paths in `blacklist` are those that programs see. For example, `/home/johndoe/.ssh` stands for a directory of the
  virtual user `johndoe`, and with `"bind": [["/mnt", "/home/you/Downloads"]]`, `/mnt/private` stands for
  `/home/you/Downloads/private`. The paths in `whitelist` are always those of the host.
- A symbolic link in a mount can lead to one file in the sandbox and to another one on the host. If it is part of a
  path in `blacklist`, both are excluded. For example, `/var/run` usually is a link to `/run`. If `bind` makes `/`
  available at `/host`, the path `/host/var/run/docker.sock` therefore also stands for `/run/docker.sock` on the host.
- The root directory itself cannot be in `whitelist`. The pattern `/*` stands for everything in it.
- Programs always see `/proc` with the processes of the session. It cannot be excluded, because pallium needs it itself.
  You can exclude files in it, such as `/proc/sys`.

#### Excluded files in available directories

It is safer to make exactly those files available that a program needs than to make a whole directory available and to
exclude some files in it. In particular, do not make your complete home directory available to programs that you do not
trust. They could change the settings of your shell, for example, and thus gain access to everything.

Programs cannot read, rename or delete excluded files. They also cannot rename a directory that contains such a file,
and get the error message "Device or resource busy". It is also a separate file system for them, so they have to copy
files instead of moving them there. Most programs do this on their own.

Use `blacklist` to hide a file. Covering it with another file or an empty `fsmount` only hides it in the sandbox:
because this does not count as excluding the file, pallium still allows mount namespaces, and a program can remove the
cover in one of its own and read the original. A file that only a pattern in `blacklist` excludes stays available if
`bind` makes exactly this file available at another path, because a rule for a single path takes precedence over a
pattern. On a Btrfs subvolume that belongs to you, a program that runs as you can read the excluded files through a
snapshot of the subvolume that it creates.

If a program can change the directory of an excluded file, it could circumvent this in a mount namespace of its own.
That is why programs cannot create any in such a sandbox. This also applies if you make your home directory available,
because it contains the directories of pallium. Some programs need mount namespaces, such as Flatpak, Steam and
Bubblewrap. Browsers such as Chromium and Firefox work, because they only use other namespaces for their own sandbox.
If you set [`"unpriv_user_ns"`](#user-namespaces) to `true`, the others work, too, but every program can then read,
rename and delete the excluded files. pallium shows a warning in this case. With [`"gvisor": true`](#gvisor), there is
neither the danger nor the restriction.

The rules are about paths. If you move an excluded file yourself, the next session does not exclude it at its new
place. pallium warns you at the end of a session if an excluded file has got another name, and at the beginning if
there is no file at an excluded path.

Rules for files in the home directory of a temporary virtual user (`$tmp`) have no effect, because pallium copies these
files only after it has set up the sandbox. Use a persistent virtual user to exclude files that come from the skeleton.

#### Mount points

The path on the host in `bind` can be relative to the directory in which you start pallium. The path in the sandbox does
not have to exist. If it is in a directory of the host, pallium creates it there, so `["/home/you/project/data", …]`
leaves an empty file or directory `data` in your project. If you are not allowed to create it, such as in `/usr`, programs
see a new directory with the same content instead. They cannot create files in it.

Without `/etc/resolv.conf`, programs cannot look up any names. Remember to add it to `whitelist` if you use the mode
`base`. All programs in the sandbox, and the libraries that they need, have to be in `whitelist` in this mode, too.

If the sandbox contains neither the current directory nor a home directory, programs start in the root directory. The
property `workdir` selects another one. It does not affect programs in the other namespaces (`--namespace`), and with a
virtual user or `paths`, it does not affect those that you start with `--root`.

The programs can read the original paths of all directories that you have made available in `/proc/self/mountinfo`. If the
names of your directories are a secret, do not use them in a sandbox.

### Real Users

If you run pallium as root, the programs in the sandbox run as root, too. Root can circumvent restrictions of the file
system, which is why pallium shows a warning. Specify another user of the system with the property `user`. The programs
then have the user ID and the groups of this user, and no privileges:

```json
{
  "sandbox": {
    "user": "john",
    "virtuser": "browser"
  }
}
```

In this example, there is also a virtual user. Their home directory belongs to John. Without a virtual user, the programs
can access all files that John can access.

If the programs are supposed to run as root, `"user": "root"` turns off the warning.

The user must have an entry in the file `/etc/passwd`. pallium does not find users who only exist in another source,
such as LDAP or systemd-homed. The same applies to the user who starts pallium with `sudo`.

### User Namespaces

On most systems, every user can create user namespaces, in which programs have root privileges. This gives them access to
parts of the kernel that are otherwise reserved for root, and many vulnerabilities of the kernel can only be exploited in
this way. With `"unpriv_user_ns": false`, programs in the sandbox cannot create any. As a consequence, programs that have
a sandbox of their own no longer work, for example Chromium and Flatpak. Do not turn off the sandbox of a browser in order
to use this property, because this would remove more protection than it adds. The value `false` is available on the
architectures amd64, 386, arm64 and arm.

Without this property, programs can create user namespaces, but no mount namespaces if they could get access to
[excluded files](#excluded-files-in-available-directories) in this way. The value `true` permits these as well.

### gVisor

Normally, programs in a sandbox use the kernel of the system directly. If one of them exploits a vulnerability of the
kernel, it can leave the sandbox. [gVisor](https://gvisor.dev/) is another kernel, which runs as a normal process. It
handles the system calls of the programs itself, and only needs a small part of the real kernel for this. The largest
part is for network connections, which gVisor passes on so that they use the network of the session. No root privileges
are necessary to use gVisor:

```json
{
  "sandbox": {
    "gvisor": true,
    "virtuser": "browser"
  }
}
```

gVisor does not determine which files the programs can access. Only a [virtual user](#virtual-users) or the property
[`paths`](#file-system) does. Without them, programs on gVisor can access all of your files.

gVisor consists of the program `runsc` and, in newer releases, the directory `gvisor-bin` next to it. They are
[part of the releases of pallium](/README.md#binary-download) whose names contain `bundle`, and `install.sh` installs
them. Otherwise, the [installation guide of gVisor](https://gvisor.dev/docs/user_guide/install/) explains how to get
them. `runsc` has to be a statically linked program, as the official releases are, and the version of Linux has to be at
least 5.3.

Some things are different on gVisor:

- Not every program works, because gVisor does not have all features of Linux. Programs also start more slowly, and
  everything that involves many files takes longer.
- `/dev`, `/proc` and `/sys` always exist, and gVisor determines what is in them. Devices of the system, such as
  `/dev/video*`, are not available. pallium shows a warning if `whitelist`, `bind` or `fsmount` contains such a path,
  because these rules have no effect. Those in `blacklist` do not have any effect there either.
- If root runs the programs, they cannot use raw sockets. For example, `ping` only works for other users.
- gVisor checks the permissions of files itself, and does not know access control lists (ACLs). If an ACL is the only
  reason why a [real user](#real-users) cannot access a file, do not make this file available.
- Programs can start other programs even from file systems that are mounted with the option `noexec`.

Root on gVisor is not root of the system. However, such a program can still change all files that are available in the
sandbox, for example those in `/usr`. If you run pallium as root, select [another user](#real-users) with gVisor, too.

Only the programs in the last namespace of a session run on gVisor. Those of the hops, such as OpenVPN, and those that you
start in another namespace with [`--namespace`](/README.md#shell) use the kernel of the system.

## Bridging

When **run as root**, pallium supports exposing an ethernet bridge to your default network namespace. This enables you
to route the traffic of your entire system or single virtual machines through pallium.

To enable a bridge, add a `bridge` property to the `network` object of a profile. The following name/value pairs are
supported:

| Name | Value |
|---|---|
| name | The name of the bridge, which is exposed in the default network namespace. By default, pallium chooses a name, such as `pallium0`. |
| dhcp | If set to `true`, machines that are connected to the bridge learn their addresses, their gateway and their DNS servers automatically, over DHCP and IPv6 router advertisements. This should be enabled if you wish to route virtual machine traffic through pallium. |
| routes | A string array of CIDR notations. If the array is not empty, the specified networks are added as routes via the bridge to the default network namespace. All traffic needs two routes, `0.0.0.0/0` for IPv4 and `::/0` for IPv6. |
| reserved_bypass | If set to `false`, `routes` also applies to private and reserved addresses, such as `192.168.0.0/16`. By default, they do not use the bridge, so your local network can still be reached. A route that only consists of such addresses is therefore an error. |
| eth_bridge | Connects network interfaces of the host with the bridge, see [Connecting network interfaces](#connecting-network-interfaces). |

To route traffic from the default network namespace through the bridge, pallium makes use of a trick. As the IP
addresses of entry nodes are not tracked by pallium (because that would require tracking Tor circuits, parsing VPN
configuration file formats or resolving DNS names of proxies), it does not route traffic, like VPN software classically
does, by duplicating the default route for the entry node. Not tracking entry nodes also means that routing loops cannot
be eliminated by classical means when requesting e.g. a default route to be added through the bridge. For this reason, a
second routing table is added to the default network namespace in case traffic is supposed to be routed through the
bridge. Traffic that originates in the default network namespace is then marked to use the secondary routing table,
while traffic that is only forwarded through the default network namespace, which includes the traffic to the entry node
that originates in another namespace, continues to use the default table.

For example, this profile routes all traffic of the computer through Tor:

```json
{
  "network": {
    "chain": [{"type": "tor"}],
    "bridge": {"routes": ["0.0.0.0/0", "::/0"]}
  }
}
```

Your computer can still be reached from outside while the session is running, for example over SSH, because answers to
such connections do not use the bridge. Note the following:

* The host keeps its DNS servers. If one of them is in the local network, such as your router, the queries do not use
  the bridge, so its operator still sees which names your computer looks up. pallium shows a warning in this case.
  Configure a server on the internet to avoid this.
* Traffic that your computer only passes on does not use the bridge. This applies to containers, for example those of
  Docker, and to virtual machines, unless they are [connected with the bridge](#connecting-network-interfaces).
* Programs that choose the way of their packets themselves bypass the bridge. Examples are other VPN software, and
  `curl` with the option `--interface`.
* Programs lose the connections to the networks in `routes` that they have opened before the session. Otherwise, these
  connections would bypass the chain. This does not always work for UDP and for peer-to-peer programs, so start programs
  such as those for video calls and file sharing after the session.
* When the session ends, the traffic takes its usual way again. There is no kill switch for the bridge.
* Only one session at a time should have a bridge with routes. See
  [the limits of the bridge](architecture.md#bridge) for details.
* When systemd-networkd starts, it removes the rules of other programs, unless its configuration file
  `/etc/systemd/networkd.conf` contains `ManageForeignRoutingPolicyRules=no`. After that, the traffic bypasses the
  bridge.
* The kernel must provide the module `nft_fib_inet`, as those of the common distributions do.

### Connecting network interfaces

A virtual machine can be connected with the bridge directly if its software supports this, see
[the example](examples.md#running-a-virtual-machine-behind-tor). The object `eth_bridge` connects network interfaces that
already exist, such as the TAP device of a virtual machine, or a second network card to which other computers are
connected:

| Name | Value |
|---|---|
| **devices** | Array with the names of the network interfaces. They must not belong to another bridge. |
| name | The name of the additional Ethernet bridge that contains all of them. By default, pallium chooses a name, such as `pallium-br0`. |

```json
{
  "network": {
    "chain": [{"type": "tor"}],
    "bridge": {
      "dhcp": true,
      "eth_bridge": {"devices": ["tap0"]}
    }
  }
}
```

If one of the network interfaces has IP addresses, the host cannot use them during the session. The end of the session
restores the previous state.

## Commands

The object `run` contains the command that `pallium run` executes as soon as the session is ready. The session ends
together with this command.

| Name | Value |
|---|---|
| command | The command. A string is a command line for the shell `/bin/sh`, which can contain variables and several commands. An array contains a program and its arguments, such as `["firefox", "--private-window"]`, and does not use a shell. (Default: the shell in the environment variable `SHELL`) |
| quiet | If set to `true`, sessions of this profile start without messages about the connection, as with the option [`--quiet`](/README.md#run) of the command line. |

`pallium shell` and `pallium exec` start other programs in a session, and do not use the command in the profile.

## Settings for all users

The file `/etc/pallium/global.json` contains settings for all users of the computer. It is optional. Its only property
is the object `paths`, which determines which programs pallium uses:

```json
{
  "paths": {
    "openvpn": "/opt/openvpn/sbin/openvpn",
    "tun2socks": "tun2socks-linux-amd64"
  }
}
```

The name of each property is that of a program: `openvpn`, `pppd`, `runsc`, `slirp4netns`, `slirpnetstack`, `ssh`,
`tor`, `tun2socks` or `xpra`. Its value is an absolute path, or the name of another program in one of the directories
in the environment variable `PATH`. Other names have no effect. A path in a profile, such as `openvpn_path`, takes
precedence. If the object contains `tun2socks`, all hops of the types SOCKS, HTTP, SSH and Tor use this program instead
of the client in pallium.

The file must belong to root, and nobody else may be able to write to it. Otherwise, pallium reports an error.
`pallium debug` shows which programs pallium finds.

## Limitations

This is a summary of what pallium does not support, or only under certain conditions.

**Network**

* The hops [HTTP](#http), [SSH](#ssh) and [Tor](#tor), and version 4 of [SOCKS](#socks), do not support UDP. Programs
  can look up names nevertheless, but not use HTTP/3 or most video calls, for example. No proxy, which includes SSH and
  Tor, supports `ping`.
* [PPP](#ppp) and version 4 of SOCKS do not support IPv6.
* A [bridge](#bridging) and PPP require root privileges. PPP must be the first hop.
* [Without root privileges](#network-without-root-privileges), the data rate is lower, `ping` requires a setting of the
  kernel, and there are no other protocols than TCP and UDP.
* [Port forwarding](#port-forwarding) only supports IPv4. It makes ports of the session available on the host, but not
  the other way round.
* If a program such as `ssh` or `tor` ends, pallium does not start it again. The traffic is then blocked until you start
  the session again. Likewise, pallium does not notice if the [DNS servers of the host](#dns-servers) change.
* pallium only routes traffic. Programs that ask a service of the host over [D-Bus](#dns-servers) to do something, such as
  `resolvectl`, can cause traffic outside of the chain.

**Sandbox**

* Without [gVisor](#gvisor), a sandbox does not protect the system from programs that exploit vulnerabilities of the Linux
  kernel. gVisor is only available for the architectures x64 and 64-bit ARM, and not all programs work on it.
* A sandbox does not limit how much memory, processor time and disk space the programs use.
* Without the property [`paths`](#file-system) and without a [virtual user](#virtual-users), programs can access all of
  your files. Then they also see the network interfaces of the host in `/sys`.
* If a profile [excludes files in available directories](#excluded-files-in-available-directories), programs that need
  mount namespaces do not work in some cases, for example Flatpak.
* `"unpriv_user_ns": false` only works on the architectures amd64, 386, arm64 and arm.
* On some architectures, such as s390x, programs can get access to excluded files in directories that they can change.
  pallium shows a warning then.
* On a Btrfs subvolume that belongs to the user, a program can read excluded files in it through a snapshot that it
  creates of the subvolume.
* Selecting [another user of the system](#real-users) requires root privileges and an entry in `/etc/passwd`.
* [`gui` and `audio`](/README.md#gui-commands-and-audio) make a sandbox permeable to a certain extent.

**System**

* pallium needs Linux 5.11 or later, or 5.2 with root privileges. gVisor needs 5.3.
* User namespaces must be available, unless you only use pallium as root. On Ubuntu, this requires
  [an AppArmor profile](/README.md#ubuntu).
* If a file system is mounted below `/etc`, as Docker does with `/etc/hosts` in its containers, programs in a session do
  not see it. Without root privileges, a session does not even start then.
