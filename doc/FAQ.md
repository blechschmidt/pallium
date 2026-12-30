# FAQ
## How can you claim protection against Linux kernel exploits?
[gVisor](https://github.com/google/gvisor) is an implementation of (a substantial part of) the Linux kernel in Go.
It runs as a userspace program on a normal Linux kernel and intercepts system calls (for example through ptrace or KVM).
Instead of simply passing the syscalls to the host kernel, their functionality is implemented in gVisor itself.
As a consequence, applications running inside gVisor profit from a kernel with Go's memory safety guarantees.
Exploits that breach the Linux kernel are unlikely to work inside gVisor as well.
This is only a very brief explanation. More information on this topic can be found on the
[gVisor website](https://gvisor.dev/docs/).

## How does pallium compare to other sandboxing projects?
The following table attempts to provide a fair comparison to other sandboxing solutions. Please feel free to submit a PR
in case you think that the comparison is erroneous, biased, or missing important features.

| Feature                               | pallium             | firejail           | bubblewrap         |
|---------------------------------------|---------------------|--------------------|--------------------|
| Rootless sandboxing                   | :heavy_check_mark:¹ | :x:                | :heavy_check_mark: |
| Network hop chaining                  | :heavy_check_mark:  | :x:                | :x:                |
| Support for kernel exploit protection | :heavy_check_mark:  | :x:                | :x:                |
| Ready-to-use application profiles     | :x:                 | :heavy_check_mark: | :x:                |
| Advanced seccomp support              | :x:                 | :heavy_check_mark: | :heavy_check_mark: |

¹ Not all operations are supported without root privileges, but pallium never requires to be SUID.

## How does pallium relate to Docker, Kubernetes or gVisor?
Under the hood, pallium uses the primitives provided by the Linux kernel that are also used by Docker or Kubernetes.
Specifically, this includes namespaces, such as user, mount, network and PID namespaces. Pallium mainly differs in that
it does not require or support container images. Instead, the host file system is used, or a restricted version thereof.
The gVisor application layer kernel is simply executed in that environment.

## Why does ping report "Packet filtered" without root privileges?
Without root privileges, pallium itself sends the echo requests of `ping` to the network. The kernel of the host permits
this only to certain groups. This command permits it to everybody until the next reboot:
```shell
sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"
```
Everything else works without this setting. The details are described in
[the overview](overview.md#network-without-root-privileges).

## What are your future ideas for pallium?
- Check whether it would be feasible to support the installation of packages onto an overlayfs inside an unprivileged
user namespace. [This question](https://unix.stackexchange.com/a/614546) deals with a similar problem. It could work
in conjunction with a `bindfs` that maps the overflown root ID (65534) to 0 inside the namespace.

## How can I contribute?
Contributions are welcome. Please simply send a pull request. Help with packaging for various distros is also wanted
and very welcome.

Considering feature requests, it would be great if you could make a serious attempt at implementing the requested
feature yourself and submit it as a pull request.

## Why is it called pallium?
Pallium is named after [the Roman cloak](https://en.wikipedia.org/wiki/Pallium_(Roman_cloak)). Like a cloak, pallium is
supposed to provide a reasonable level of protection.

## What is different from the former version in Python?
Up to v0.1.0-alpha5, pallium was written in Python. Your profiles and virtual users remain usable. The following has
changed:

- Mistakes in a profile, such as unknown properties and values of the wrong type, were often ignored. pallium now
  reports them and does not start a session.
- Profiles can also be in [YAML format](/doc/overview.md#file-formats). A file with the extension `.yml` or `.yaml`
  takes precedence over the one with the extension `.json`.
- `pallium run` and `pallium exec` return the exit status of the program. Before, the exit status was usually 0.
- Fewer other programs are necessary. pallium no longer needs tun2socks, slirpnetstack, slirp4netns, dnsmasq, `nft`,
  `iptables` and `ip`.
- A sandbox is stricter in some cases. In particular, programs that need mount namespaces, such as Flatpak, do not work
  if the profile [excludes files in available directories](/doc/overview.md#excluded-files-in-available-directories).
- The Python package does not exist any more. The [Go package](/README.md#go-package) takes its place.
- `pallium debug --pyshell` opens [a console with fixed commands](/README.md#debug) instead of a Python shell.

End all sessions before the update, because the new version cannot stop those of the former one. `install.sh` removes a
former version that `pip` has installed. It leaves the programs that the former `install.sh` has downloaded into
`/usr/local/bin`: `tun2socks`, `slirpnetstack`, `runsc` and `containerd-shim-runsc-v1`. You can delete them if nothing else
needs them. If you run `install.sh` again afterwards, it installs the version of gVisor with which pallium has been
tested.

## Why is it programmed in Go?
The project started out as a simple script which was straightforward to write in Python. As pallium has grown, the
advantages of Go have become more important: The result is a single static executable, which runs on every distribution
without an interpreter or libraries. gVisor is written in Go as well, so pallium itself contains its network stack
instead of depending on additional programs. Go programs can use pallium [as a package](/pkg/pallium).
