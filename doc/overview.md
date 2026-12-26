# Profiles

Pallium profiles are defined by JSON objects in files with `.json` file extension located in
`~/.config/pallium/profiles/`. When run as root, the profile folder is `/etc/pallium/profiles/` instead.
The name of a profile is its file name without its file extension.

Profiles support the `run` operation, which launches a session. When a session is launched,
the chain is built and applications can be run  inside that session.
For chains with Tor hops this means that one session corresponds to one Tor circuit.

## Chain definition

The chain of hops is defined using the `chain` property. It is an array of objects, where each object has a `type`
property that specifies the type of hop as a string. Currently, the following types are supported:

* OpenVPN
* SOCKS
    * Tor
    * SSH
* HTTP (`CONNECT` method)
* WireGuard
* PPP, for another connection to your internet provider with PPPoE
* [Script](#script), for a VPN that pallium does not support itself, such as OpenConnect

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

Whether programs can use IPv4, IPv6 or both depends on the server, and also whether there is a DNS server. If the VPN does
not lead to the internet, see [Kill switch](#kill-switch). Programs cannot reach the address of the VPN server itself,
because the way there does not lead through the VPN. If this is necessary, use a second address or name of the server that
is different from the one in the configuration file.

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

### Kill switch

The traffic of programs, and that of the hops behind another one, cannot bypass a hop. If a hop does not work any more,
this traffic is blocked.

Some VPNs do not lead to the internet, but only to certain networks, such as that of a company. Programs can then only
reach these networks. If they try to connect to other computers, they get an error at once.

With `"kill_switch": false`, traffic bypasses a hop that does not work any more, and everything that is not in the
networks of such a VPN bypasses the hop from the beginning. If the VPN does not provide any DNS server, programs then use
the same servers as without this hop. There is one exception: if a VPN leads to the internet, but only with IPv4,
programs cannot use IPv6, because this would reveal your address.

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

The sandbox feature is currently in an early stage of development. It is **unstable and details may change**.
The sandbox is either used when a virtual user is configured or when the `paths` property is defined.

### Virtual Users
In unprivileged mode, pallium allows you to make use of virtual users. A virtual user is identified by a username.
When making use of a virtual user, mount and pid namespaces are used in an effort to isolate the virtual user by
mounting tempfs or special file systems over commonly shared locations, such as `/tmp`, `/var/cache`, `/dev/shm`,
`/run`, etc. In addition, a persistent home directory for the virtual user is created at
`~/.config/pallium/virtuser/<virtuser-name>/home`, which is mounted over the original user's home.

To make use of a virtual user, define an object called `virtuser` with the desired username as `name` property inside a
`sandbox` object as described in the table below. Alternatively, you can simply supply a username as a string.

| Name     | Value                                                                                                |
|----------|------------------------------------------------------------------------------------------------------|
| **name** | User name of the virtual user.                                                                       |
| skeleton | Path to directory which is copied to the user's home directory upon creation. (Default: `/etc/skel`) |

The virtual user feature makes use of unprivileged user namespaces and user namespace nesting. First, an unprivileged
user namespace is created, in which the original user is mapped to UID 0 to serve as an administrative user namespace.
Inside this administrative user namespace, network, mount and
pid namespaces are set up to isolate everything running inside.
In a second step, another user namespace is created inside these namespaces as a child of the administrative namespace
and UID 0 is mapped back to the UID of the original user. This ensures that code inside the child namespace cannot
tamper with the configuration of the administrative namespace.

If you supply the special value `$tmp` as the name of the virtual user, the virtual user will be temporary.
In this came, no persistent home directory will be created at `~/.config/pallium/virtuser/`. Instead, a `tmpfs` file
system will be used as the user's home inside the container.

### File System
TODO

## Bridging

When **run as root**, pallium supports exposing an ethernet bridge to your default network namespace. This enables you
to route the traffic of your entire system or single virtual machines through pallium.

To enable a bridge, add a `bridge` property to the `network` object of a profile. The following name/value pairs are
supported:

| Name   | Value                                                                                                                                                                                                                                                                |
|--------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| name   | The name of the bridge, which is exposed in the default network namespace.                                                                                                                                                                                           |
| dhcp   | If set to `true`, machines that are connected to the bridge learn their addresses, their gateway and their DNS servers automatically, over DHCP and IPv6 router advertisements. This should be enabled if you wish to route virtual machine traffic through pallium. |
| routes | A string array of CIDR notations. If the array is not empty, the specified networks are added as routes via the bridge to the default network namespace.                                                                                                             |

To route traffic from the default network namespace through the bridge, pallium makes use of a trick. As the IP
addresses of entry nodes are not tracked by pallium (because that would require tracking Tor circuits, parsing VPN
configuration file formats or resolving DNS names of proxies), it does not route traffic, like VPN software classically
does, by duplicating the default route for the entry node. Not tracking entry nodes also means that routing loops cannot
be eliminated by classical means when requesting e.g. a default route to be added through the bridge. For this reason, a
second routing table is added to the default network namespace in case traffic is supposed to be routed through the
bridge. Traffic that originates in the default network namespace is then marked to use the secondary routing table,
while traffic that is only forwarded through the default network namespace, which includes the traffic to the entry node
that originates in another namespace, continues to use the default table.
