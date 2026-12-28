# Integration tests

The integration tests create network interfaces, change firewall rules and route all traffic of a system through
pallium. They run in disposable virtual machines, so that a mistake can only break the network of the virtual machine,
but not that of the computer on which you start the tests.

The unit tests are next to the code. `go test ./...` runs them and skips the integration tests. Some tests of
`internal/transfer` need the system call `openat2`, which some containers and services block. `go test -v` shows whether
they were skipped. If a C compiler is installed, `GORACE=atexit_sleep_ms=0 go test -race ./...` also looks for data
races. Without the variable, processes wait for a second before they end, which is too long for some tests.

- [Running the tests](#running-the-tests)
- [Adding tests](#adding-tests)
- [The service lab](#the-service-lab)
- [The reboot timer](#the-reboot-timer)
- [How the virtual machines work](#how-the-virtual-machines-work)
- [Updating the disk image](#updating-the-disk-image)
- [Other distributions](#other-distributions)
- [Continuous integration](#continuous-integration)
- [Testing the harness](#testing-the-harness)

## Running the tests

```sh
go run ./test/vm/cmd/vmtest run                                # all tests
go run ./test/vm/cmd/vmtest run vpns tor                       # only these parts of the suite (groups or single shards)
go run ./test/vm/cmd/vmtest run -run 'TestEnvironment/tun'     # only the tests that match a regular expression
go run ./test/vm/cmd/vmtest list                               # list the shards
go run ./test/vm/cmd/vmtest shell                              # open a shell in a virtual machine
```

You need Linux on x86-64, Go, 4 GiB of free memory and 8 GB of disk space, or 15 GB with all [other
distributions](#other-distributions), but no root privileges. QEMU is used if it is installed. Otherwise, it is
downloaded from the package archive of the system, if that is Ubuntu or Debian. `sudo ./install.sh --no-dependencies
--test-dependencies` installs Go, QEMU and pallium itself.

The first run also creates the [disk image](#updating-the-disk-image) of the virtual machines. It downloads 2 GB and
takes about 20 minutes without hardware virtualization.

The suite consists of shards, which run at the same time in separate virtual machines if the system has enough free
resources. They belong to these groups, whose names `vmtest run` accepts as well:

| Group | Content |
|---|---|
| `cli-sandbox` | Commands and options, sessions, sandbox, virtual users, gVisor, and the Go package |
| `proxies-tor` | Hops with a SOCKS or HTTP proxy, SSH or Tor, DNS, leaks, and what happens if a hop fails |
| `vpns` | Hops with OpenVPN, WireGuard, PPPoE or a script such as that for OpenConnect |
| `bridge-routing` | Bridge, DHCP, virtual machines, all traffic of a system, port forwarding, and the service lab |
| `gui-audio` | Programs with windows and sound, among them the examples with browsers, Zoom and Transmission |
| `distributions` | The executable of a release on [several distributions](#other-distributions) |
| `installation` | `install.sh` on several distributions. These shards depend on the servers of others, so they only run if you name them or their group. |

The exit status is 0 if all tests have passed, 1 if tests have failed, and 2 if they could not be run. (`go run` turns 2
into 1.) The summary at the end shows a directory with logs for each shard:

| File | Content |
|---|---|
| `result.json` | The result, its explanation, the exit status of the tests, the number of tests, and the duration without the wait for free resources |
| `output.log` | The output of the tests |
| `journal.log` | The system log of the virtual machine, including the time before a restart |
| `artifacts/` | The files that the tests have written to `$PALLIUM_TEST_ARTIFACTS` |
| `console.log`, `qemu.log` | The console of the virtual machine and the messages of QEMU |

The result of a shard is one of these:

| Result | Meaning |
|---|---|
| `passed` | All tests have passed |
| `failed` | A test has failed, or no test was run |
| `timed out` | The tests did not end in time |
| `rebooted` | The [reboot timer](#the-reboot-timer) was not cancelled, because the network is broken or the tests took too long |
| `error` | The harness could not run the tests |

These environment variables change the defaults:

| Variable | Meaning |
|---|---|
| `PALLIUM_VM_CACHE` | Directory for downloads, disk images and logs. The default is `~/.cache/pallium-vm`. |
| `PALLIUM_VM_ACCEL` | `kvm` for hardware virtualization, `tcg` for software emulation. The default is `auto`: KVM if it works, and otherwise software emulation, which is up to ten times slower. |
| `PALLIUM_VM_QEMU` | Path of `qemu-system-x86_64`. The program `qemu-img` must be in the same directory. |
| `PALLIUM_VM_PATIENCE` | How long to wait for memory that other programs use, for example `2h`. If no virtual machine could run for this time, the harness gives up. The default is `10m`. |

`vmtest info` shows what applies to your system. `vmtest clean` deletes the files of older versions from the cache.

## Adding tests

The tests are in the package [`test/integration`](integration). They are compiled on the host and copied into the
virtual machine, together with `install.sh`, `extra`, `test/integration/testdata` and the documentation. The programs
`pallium`, `firefox_wrapper`, `with-reboot-timer`, [`lab`](#the-service-lab) and `example-tor`, which is the program in
[`examples/tor`](../examples/tor), are in the `PATH`. Other files of the repository are not available.

[`shards.json`](integration/shards.json) assigns each test to at least one shard. Each shard gets its own virtual
machine, in which its tests run one after another. `go test ./test/vm` reports tests that do not belong to any shard.

| Field | Meaning |
|---|---|
| `name`, `description` | |
| `group` | The part of the suite to which the shard belongs, see [above](#running-the-tests) |
| `tests` | Regular expression that selects the tests, as in `go test -run` |
| `user` | `root` or `tester`, an unprivileged user who can use `sudo` without a password |
| `reboot_timer` | Whether the tests run under the [reboot timer](#the-reboot-timer) |
| `internet` | Whether the virtual machine can access the internet. The default is `false`. |
| `system` | The [distribution](#other-distributions) in the virtual machine. By default, it is the disk image for the tests. |
| `optional` | Whether the shard only runs if you name it or its group. The default is `false`. |
| `cpus`, `memory` | Size of the virtual machine. The default is 2 CPUs and 2048 MiB. |
| `timeout_seconds` | Time limit with hardware virtualization. The default is 600. Without it, the limit is four times as long. |

Please follow these rules:

- Tests must not depend on external servers. The virtual machine has neither a default route nor a DNS server, unless
  the shard sets `internet`. Use the [service lab](#the-service-lab) instead.
- A test that routes all traffic, or that can interrupt the network of the system in another way, must first call
  `guard.RequireRebootTimer(t)`. Its shard needs `"reboot_timer": true`.
- Test what a session changes on the host with `thisMachine` as well, not only with a host in a namespace. udev changes
  the hardware addresses and kernel parameters of new interfaces of the system a moment after their creation. It does
  not see those in other network namespaces.
- Tests of an example in the documentation must use the profile from there. The function `docs.Profile` of the package
  [`test/docs`](docs) returns it, and replaces parts such as the address of a server. It fails if the documentation has
  changed so that the test does not fit any more.
- If a test uses something else than the real program or service, say so in the
  [porting matrix](../doc/porting-matrix.md).
- Write files that help to understand a failure, such as packet captures, to `$PALLIUM_TEST_ARTIFACTS`.
- Do not create another package for integration tests, because the harness compiles only this one. Its function
  `TestMain` keeps the tests from running outside of a virtual machine.

Most tests run the program `pallium` like a user. If possible, they run both as `root` and as `tester`. These functions
help to write them:

| Function | Purpose |
|---|---|
| `pallium`, `outcome.expect` | Runs a command of pallium until its end, and compares its exit status and its output with the expected ones |
| `addProfile` | Creates a profile that can be selected by its name |
| `startPallium`, `startWaiting` | Starts pallium in the background, so that the test can send signals to it and wait for its output. `startWaiting` returns when the command of the profile has written `ready`. |
| `newTerminalUser` | Opens a terminal. The method `enter` presses keys, and `expect` waits for output. Wait for a prompt before you enter something. Otherwise, a shell can lose it. |
| `stateOf` | Returns the process IDs and network namespaces of a session |
| `newSessionCheck` | Compares the processes, namespaces, mounts, network interfaces and files before and after sessions |
| `inSandbox`, `execIn` | Run a script in a session with a certain sandbox, or in a running session, and return its output |
| `virtualUser` | Returns the directory of a virtual user, and deletes it before and after the test |
| `newPalliumClient` | Starts a [lab](#the-service-lab) with a client. Its method `start` starts a session with certain properties of the network, and `exec` runs programs in it. The test requires root privileges, but the sessions do not: `forEachUser` runs a function as `root` and as `tester`. |

`TestCleanup` ends sessions in all possible ways and checks that nothing is left of them. Extend it if pallium creates
something new outside of its namespaces.

These functions help to test code that uses namespaces, see [`doc/architecture.md`](../doc/architecture.md):

| Function | Purpose |
|---|---|
| `asSupervisor` | Runs the test as root in a user namespace if it does not have root privileges, so that it can create sets of namespaces with `createSet` |
| `startSession` | Starts a small session with two connected sets of namespaces, in which the test can run programs with `run` and `shell` |
| `startFrontEnd` | Does the same in a separate process, which can get signals and use a terminal |
| `newLeakCheck` | Compares the processes, namespaces, mounts, network interfaces and files before and after a session |
| `startChain` | Connects two sets of namespaces with each other and with a host, optionally with a WireGuard tunnel and a bridge |
| `thisMachine`, `clientOf`, `newHost` | Return a host for `startChain`: the virtual machine itself, the client of a [lab](#the-service-lab), or a new set of namespaces |
| `cable` | Connects two hosts with a pair of network interfaces that udev leaves alone |
| `loopbackTest` | Sends packets through a link and checks that none of them reaches the loopback interface at its other end. Extend `TestHostLoopback` if something new connects sessions with the host. |
| `host.expectRestored` | Checks at the end of the test that the interfaces, addresses, routes, firewall rules and network parameters of the host are the same as before |

The virtual machine has neither a screen nor a sound card. These functions replace them:

| Function | Purpose |
|---|---|
| `newDesktop` | Returns the desktop of the user `tester`. If the test runs as root, pallium is called as if this user had used `sudo`. The method with the same name of a client of the [lab](#the-service-lab) starts a complete desktop on it. |
| `desktop.startDisplay` | Starts an X server that keeps its screen in memory, and that requires a cookie |
| `desktop.showWindow` | Checks that a window of a program in a certain sandbox appears on this screen, and that nothing remains of the session |
| `desktop.awaitWindow`, `desktop.awaitColor` | Wait until a window with a certain title, or an area with a certain color, appears on it. A window is empty at first, so its title alone does not show that it works. |
| `desktop.quit` | Closes a window like a user and waits until its program ends |
| `desktop.startSound` | Starts a PulseAudio daemon that discards all sound, but lets others record it |
| `desktop.expectTone` | Checks that a program plays a certain tone through this daemon |
| `addWebsite`, `configureChromium`, `configureFirefox` | Add a page with sound and a download to the web server of the lab, and make a browser open it without asking anything. The methods of the page check what the user and the server notice. |

## The service lab

The package [`test/services`](services) contains a small internet for the tests. It consists of network namespaces in
the virtual machine, so that it needs neither external servers nor a connection to the internet:

```text
client --------- home ------+                +------ servers ------ socks, http-proxy, ssh, openvpn,
client2 -------- home ------+                |                      wireguard, openconnect, tor
                            +--- internet ---+
client --------- dsl -------+                |
                                             +------ targets ------ target
```

pallium runs on the machine `client`. The machine `internet` is the router. It also belongs to the internet provider of
the client. The machine `target` contains a web server that returns the address of its client. As each server has other
addresses, the answer shows which way a connection has taken. Every start creates new keys and passwords.

| Service | Server | Name | Addresses |
|---|---|---|---|
| (always) | Web server for HTTP and HTTPS, also known as `api.ipify.org`, `wtfismyip.com` and `check.torproject.org` | `web.test` | 192.0.2.80, 2001:db8:192::80 |
| (always) | Public DNS server over UDP and TCP | `resolver.test` | 1.1.1.1, 2606:4700:4700::1111 |
| (always) | DNS server of the provider, which the client uses by default | `resolver.test` | 203.0.113.1, 2001:db8:203::1 |
| `SOCKS` | Dante with a password, forwards TCP and UDP | `socks.test` | 198.51.100.10, 2001:db8:198::10 |
| `HTTPProxy` | Squid with a password | `http-proxy.test` | 198.51.100.20, 2001:db8:198::20 |
| `SSH` | OpenSSH with a key and a password | `ssh.test` | 198.51.100.30, 2001:db8:198::30 |
| `OpenVPN` | OpenVPN over UDP and TCP, with a certificate or a password, with DNS or only with routes | `openvpn.test` | 198.51.100.40, 2001:db8:198::40 |
| `WireGuard` | WireGuard | `wireguard.test` | 198.51.100.50, 2001:db8:198::50 |
| `OpenConnect` | ocserv with a password | `openconnect.test` | 198.51.100.60, 2001:db8:198::60 |
| `PPPoE` | pppoe-server of the provider with a password, on the interface `eth1` of the client | | 100.64.0.0/24 for the clients |
| `Tor` | Private Tor network with three authorities, two relays, an exit and an onion service. Tor clients use it by default. | | exit: 198.51.100.76, 2001:db8:198::76 |

The client itself has the addresses 203.0.113.10 and 2001:db8:203::10. If a server sees one of them, a connection has
bypassed the hops of pallium. The name `resolver.test` always has the address of the DNS server that has answered.

### Using the lab in a test

```go
func TestSOCKS(t *testing.T) {
	lab := services.Start(t, services.SOCKS) // stops at the end of the test
	capture := lab.Capture(t)
	profile := ... // with lab.SOCKS.IPv4, lab.SOCKS.Port, lab.SOCKS.Username and lab.SOCKS.Password
	out, err := lab.Client.CommandAs(t.Context(), tester, "pallium", "exec", profile, "curl", "https://web.test").Output()
	if err != nil || !lab.SOCKS.Contains(string(out)) {
		t.Errorf("the web server sees the address %q, error: %v", out, err)
	}
	capture.CheckLeaks(t, lab.SOCKS.IPv4)
}
```

| Function | Purpose |
|---|---|
| `Start` | Starts only the given services and returns when a client can use them. Without hardware virtualization, this takes one to six seconds, or 30 to 50 with the Tor network. |
| `Machine.Command`, `Machine.CommandAs` | Run a program on a machine, as root or as another user. The test needs root privileges (`"user": "root"`), but pallium should also be tested with `CommandAs` as `tester`. |
| `Machine.Do` | Runs a Go function on a machine |
| `Lab.AddPeer` | Adds the machine `peer` to the internet, on which a test can run servers of its own. Its addresses are 198.51.100.90 and 2001:db8:198::90. |
| `Lab.Capture` | Records all packets that leave the client, whatever pallium does with namespaces and routes |
| `Lab.CaptureServer`, `Capture.Clients` | Record the packets of a server, and return the addresses of its clients |
| `Capture.CheckLeaks` | Fails if the client has sent packets to other addresses than the given ones, or if one of these addresses has not received any packet |
| `DNSServers.Queries`, `WebServer.Requests` | What the servers have received |
| `DNSServers.Add`, `WebServer.Handle` | Add a name, or a page |
| `Lab.Check` | Uses a service with an ordinary client program, on another machine. This shows whether the service or pallium is the reason for a problem. |

If the test fails, its artifacts contain the logs of all services, the state of the network of each machine and the
recorded packets. The packets can contain passwords, but these were only valid in this lab.

Profiles need no special options for Tor and SSH. On the client, `/etc/tor/torrc-defaults` makes Tor use the private
network. `/etc/ssh/ssh_config` names the key for the SSH server, and `/etc/ssh/ssh_known_hosts` contains its public key.

Programs in the lab share the processes, the file system and the D-Bus of the virtual machine. Only the network, the
host name, `/etc` and `/sys` are separate. For example, `resolvectl` does not see the network of the client, but changes
the DNS server of the virtual machine. The programs `vpnc-script` and `wg-quick` call it.

### Using the lab on the command line

The program `lab` starts the lab, runs a program on the client and stops the lab again. The environment variable
`PALLIUM_LAB` contains the path of a JSON file with all addresses and passwords.

```sh
go run ./test/vm/cmd/vmtest shell                              # open a shell in a virtual machine, and then:
lab                                                            # open a shell on the client, with all services
lab -services socks,tor -user tester curl https://web.test     # run a program as another user
lab -check                                                     # use each service with an ordinary client program
```

## The reboot timer

A test that routes all traffic can cut the network connection of a system for good. That is why such tests run under
`with-reboot-timer`:

1. It checks that the network connections given with `-check` work.
2. It arms a systemd timer that restarts the system, and confirms that the timer is active. If this is not possible, it
   refuses to run the test.
3. It runs the test.
4. It checks the connections again and cancels the timer only if all of them work.

If the test hangs, if a connection is lost or if `with-reboot-timer` itself is killed, the timer fires. The restart
removes the interfaces, routes and firewall rules of the test.

```sh
with-reboot-timer -after 10m -check https://example.com/ -- ./integration.test -test.v
```

| Exit status | Meaning |
|---|---|
| 124 | The timer is still armed, so the system restarts soon |
| 125 | The test was not started, for example because the timer could not be armed |
| other | Exit status of the test. The timer is cancelled. |

A check is the URL of a TCP port (`tcp://<host>:<port>`) or of a web server, which may answer with any status.

### Running the tests outside of a virtual machine

The tests refuse to run on any system that is not one of the virtual machines. If you have to run them elsewhere, for
example to examine a problem with certain hardware, set `PALLIUM_TEST_ALLOW_HOST=1`. The tests still require an armed
reboot timer, so they need root privileges and systemd:

```sh
go build -o /tmp/ptest/ ./cmd/pallium ./test/vm/cmd/with-reboot-timer
go test -c -o /tmp/ptest/ ./test/integration
cd test/integration
sudo env PALLIUM_TEST_ALLOW_HOST=1 PATH="/tmp/ptest:$PATH" with-reboot-timer -after 15m \
    -check https://management.example.com/ -- integration.test -test.v -test.run '^TestBridge$'
```

Select the tests as in this example, and set the time to what they need. All tests together take more than an hour, and
many of them need the programs and the user `tester` of the virtual machines. Those that install something never run
elsewhere.

Choose the check with care: it has to use the connection that you need to control the system, for example the one to its
management server. An address in the local network can still be reachable when everything else is not. If the timer
fires, the system restarts without further warning.

## How the virtual machines work

- **Isolation:** QEMU runs with the privileges of the current user. The network exists only within the QEMU process, so
  the host needs no additional interfaces or routes. The virtual machine can reach neither the host nor the internet,
  unless the shard sets `internet`. The only exception is the address `10.0.2.100:7`, which accepts connections and
  discards all data. It shows whether the network of the virtual machine works.
- **Disk:** Changes are written to a temporary file on top of the disk image. The file is deleted with the virtual
  machine.
- **Connection:** The harness uses SSH through a random port on 127.0.0.1. The keys are created together with the disk
  image. The tests run as a systemd service in the virtual machine, so they continue when the connection is interrupted.
- **Time limits:** If the test program does not end, the reboot timer, systemd in the virtual machine, the harness and
  finally the command `timeout`, under which QEMU runs, stop it one after another. The last one works even if the
  harness hangs. If the harness is killed, QEMU ends as well.
- **Resources:** Several virtual machines run at the same time if the system has enough free resources. `-j` limits
  their number further. A virtual machine starts only if its whole memory is free and at least 1 GiB (or 10 % of the
  memory) remains for other programs. An eighth of the CPUs is left to other programs, too, and QEMU runs with low
  priority. This also works if several `vmtest` processes with the same cache directory run at the same time. The shards
  with the longest time limits start first. If other programs need the memory for longer than ten minutes, the harness
  gives up, unless `PALLIUM_VM_PATIENCE` says otherwise.

## Updating the disk image

The disk image is the Ubuntu 24.04 cloud image with all programs that the tests need. cloud-init installs them with
[`provision.sh`](vm/provision/provision.sh) when the image is created. Everything is pinned:

| What | Where |
|---|---|
| Cloud image and programs that are not in Ubuntu (URL and SHA-256 checksum) | [`pins.go`](vm/pins.go) |
| Date of the package archive snapshot | [`apt-snapshot`](vm/provision/apt-snapshot) |
| Packages | [`packages.txt`](vm/provision/packages.txt) |
| Programs that must exist in the end | [`programs.txt`](vm/provision/programs.txt) |

After a change in one of these files, the next run creates a new image. `vmtest image` does the same without running
tests. If this fails, the logs are in the directory `logs/image-<key>` of the cache.

To update the cloud image, choose a release from <https://cloud-images.ubuntu.com/releases/noble/>, and verify the
signature before you copy the checksum:

```sh
release=https://cloud-images.ubuntu.com/releases/noble/release-20261213
curl -fsSO $release/SHA256SUMS -O $release/SHA256SUMS.gpg
gpgv --keyring /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg SHA256SUMS.gpg SHA256SUMS
grep 'server-cloudimg-amd64.img$' SHA256SUMS
```

The keyring is in the Ubuntu package `ubuntu-keyring`. Set `apt-snapshot` to a time after the release of the image,
because the packages of the image can be upgraded, but not downgraded.

## Other distributions

The disk image contains everything that pallium can use. The shards of the groups `distributions` and `installation` use
the unmodified images of several distributions instead, as their users download them. They have the field `system`, and
`vmtest run -h` shows the possible names.

- `TestRelease` checks that the file `pallium-x86_64-bundle-linux` of a [release](../README.md#building) needs nothing
  from the system. It starts sessions with Tor, a sandbox and gVisor, as root and as another user. The harness builds
  the file. To test an existing one, use `vmtest run -release <path> distributions`.
- `TestInstallation` runs `install.sh` with the package manager of the distribution. Afterwards, it does the same with
  the installed pallium, Tor and gVisor. `TestInstallScript` in the group `cli-sandbox` checks the details of the script
  without the internet.

`vmtest shell -system <name>` opens a shell on such a system. Add `-internet` in order to install packages there.

[`systems.go`](vm/systems.go) contains the addresses and checksums of the images. They must include cloud-init. Images
that a distribution replaces from time to time have the address of a checksum instead, which the harness downloads
before each run.

## Continuous integration

[`run-tests.yml`](../.github/workflows/run-tests.yml) runs after each push:

| Job | Content |
|---|---|
| Formatting, vet and unit tests | Also runs `staticcheck`, checks the modules, the shell scripts and the workflows, and looks for data races |
| Known vulnerabilities | Looks for known vulnerabilities in the standard library of Go and in the libraries that pallium uses. This job can fail without a change in the repository, so "Result" does not depend on it. |
| Other systems than Linux | The only thing that pallium does there is to say that it does not work. The job compiles it for macOS and runs the same code with Node.js, because GitHub does not always have a free computer with macOS. |
| Release | The workflow [`build.yml`](../.github/workflows/build.yml): builds the files of a release, starts each one on its architecture, which QEMU emulates, compares them with those that another system builds, uses Tor and gVisor on 64-bit ARM, and runs each shard of the group `distributions` in a job |
| Disk image | Creates the [disk image](#updating-the-disk-image) if it has changed. The cache contains it for the following jobs and runs. |
| Integration tests | One job for each other group |
| Installation | The group `installation`, but only if somebody has started the workflow manually |
| Result | Succeeds if all others do, except for "Known vulnerabilities". Rules for branches can require this one. |

The summary of a run shows the results of the shards. Each job with virtual machines uploads their
[logs](#running-the-tests), which stay available for two weeks.

GitHub's runners support KVM. If it does not work on one of them, the job shows a warning and uses software emulation.
Set `PALLIUM_VM_ACCEL` to `kvm` if it should fail instead.

[`deploy.yml`](../.github/workflows/deploy.yml) uses the same `build.yml` for tags such as `v1.2.3`. If everything has
succeeded, it creates attestations for the files and a draft of the release, which a maintainer has to publish. If
somebody starts it manually for a branch, there is no draft, and the files are an artifact of the run.

The workflows refer to the actions of others by commits, because tags can change. These commands run the same checks as
the workflow:

```sh
go vet ./...
go run honnef.co/go/tools/cmd/staticcheck@2026.2.2 ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12      # only the workflows
```

## Testing the harness

This test starts nine virtual machines and shows that the tests run in them and that the reboot timer works. It breaks
the network of one virtual machine, lets a test hang in another one, and checks that the timer restarts both. It also
checks that the timer is cancelled after a successful test, and that no test runs if the timer cannot be armed.

```sh
go test ./test/vm -vm -v -timeout 1h
```

`-vm` must come after the package. Run this test after changes in `test/vm`.
