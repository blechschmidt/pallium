# Porting matrix

This document describes the port of pallium from Python to Go. It has one row for each documented usage scenario,
command line option, configuration property and Python test, and also covers features that were implemented but not
documented. It shows where a feature comes from, and which test proves that it works. Features that only the Go version
has are at the end of their section.

The port is complete. Every row has one of the final statuses, and the Python code has been removed. It was in the
directories `pallium` and `tests` up to commit [`e718f05`](https://github.com/blechschmidt/pallium/tree/e718f05662d4b566b61feda80d40a67ba89fdfd9),
to which all paths and line numbers in the columns "Source" and "Python module" refer. What pallium does not support is
in [the list of its limitations](overview.md#limitations).

Sections: [Complete runs of the integration tests](#complete-runs-of-the-integration-tests),
[Installation and distribution](#installation-and-distribution),
[Profiles, sessions and runtime behavior](#profiles-sessions-and-runtime-behavior), [Command line](#command-line),
[Configuration properties](#configuration-properties), [Hops](#hops), [Sandbox behavior](#sandbox-behavior),
[Networking behavior](#networking-behavior), [Bridge behavior](#bridge-behavior),
[Documented examples and extras](#documented-examples-and-extras), [Programming interface](#programming-interface),
[Python tests](#python-tests), [Python files](#python-files), [Findings](#findings)

## How to read the tables

| Column | Meaning |
|---|---|
| ID | Stable identifier. A new row gets the next free number of its section, and numbers are never reused. |
| Scenario | What a user can do, or what pallium does. `F01` and similar refer to the [findings](#findings) about the Python version. |
| Source | Where the behavior is documented and, if that helps, implemented. Line numbers refer to commit [`e718f05`](https://github.com/blechschmidt/pallium/tree/e718f05662d4b566b61feda80d40a67ba89fdfd9). "–" means that the Python version did not have the feature. |
| Python module | The file to port. |
| Go package | The package that implements the behavior in Go. |
| Test | The Go test that proves the behavior. Tests with the prefix `integration.` are in `test/integration` and run in a virtual machine. All others are unit tests of the Go package in the same row. "ci" stands for a check in a GitHub Actions workflow, "manual" for a check by hand. |
| Status | See below. |

| Status | Final | Meaning |
|---|---|---|
| todo | | Not ported yet. |
| stub | | Not ported yet, and incomplete or broken in the Python version, too. The step either implements the behavior or drops it. |
| ported | | Implemented in Go, but the program does not use it yet, or a test does not exist or does not pass yet. |
| pass | yes | Implemented in Go, and the test passes. |
| substituted | yes | The test passes, but uses a stand-in for a program or service. |
| skipped | yes | Implemented in Go, but cannot be tested. |
| dropped | yes | Deliberately not ported. |

The last three need an explanation below the table. "todo", "stub" and "ported" are followed by the step that takes care
of the row:

| Step | Content |
|---|---|
| T01 | Go module, package skeleton and this matrix |
| T02 | Virtual machine harness for privileged tests, with a reboot timer |
| T03 | Configuration parsing and profile management |
| T04 | Namespace, mount and process primitives |
| T05 | nftables, routing, bridge and DHCP building blocks |
| T06 | Session lifecycle and command line |
| T07 | Unprivileged networking and port forwarding |
| T08 | SOCKS, HTTP, SSH and Tor hops, DNS |
| T09 | OpenVPN, WireGuard, script and PPP hops |
| T10 | Sandbox: virtual users, file system isolation and gVisor |
| T11 | GUI and audio isolation |
| T12 | Local servers for the tests, replacing the external ones |
| T13 | End-to-end tests of every row in this matrix |
| T14 | Packaging, installation and CI |
| T15 | Documentation, removal of the Python code and final review |
| T16 | Own code in place of external helper programs |

## Complete runs of the integration tests

If a row has the status "pass" or "substituted" and names an integration test, this test passed in all complete runs of
the suite that contain it. There were four of them. The first two ran on 2026-12-27, one directly after the other. The
other two ran on 2026-12-28: the third one after step T14, which has added the shard `installer` and the group
`distributions`, and the fourth one with the final version. The only exception is explained below. The numbers do not
include tests that only consist of other tests:

| Group | Shards | First run | Second run | Third run | Fourth run |
|---|---|---|---|---|---|
| `cli-sandbox` | 7 | 535 passed, 2 skipped | 535 passed, 2 skipped | 580 passed, 2 skipped | 596 passed, 3 skipped |
| `proxies-tor` | 4 | 175 passed, 2 skipped | 175 passed, 2 skipped | 175 passed, 2 skipped | 175 passed, 2 skipped |
| `vpns` | 6 | 174 passed, 0 skipped | 174 passed, 0 skipped | 174 passed, 0 skipped | 178 passed, 0 skipped |
| `bridge-routing` | 8 | 270 passed, 0 skipped | 270 passed, 0 skipped | 270 passed, 0 skipped | 274 passed, 0 skipped |
| `gui-audio` | 7 | 60 passed, 2 skipped | 60 passed, 2 skipped | 60 passed, 2 skipped | 60 passed, 2 skipped |
| `distributions` | 8 | – | – | 92 passed, 0 skipped | 92 passed, 0 skipped |
| **all** | 40 | 1214 passed, 6 skipped | 1214 passed, 6 skipped | 1351 passed, 6 skipped | 1375 passed, 7 skipped |

- **Version:** The first run used commit `1d33ce2`, the second one `461bc9b`, which only adds this section, and the third
  one `aa01a86`. There, `TestRestrictions` failed in the shard `sandbox-user`, because it still expected the previous
  text of an error message. The table contains the repetition of this shard with commit `584f26f`, which only corrects
  the test. The fourth run used commit `cb47e01`. There, `TestProfileBridge/routes` failed in the shard `routing`,
  because the test still routed a reserved range that `ed444de` had made an error. The table contains the repetition of
  this shard with commit `b699007`, which only changes that test.
- **GitHub:** The first push with the new workflows was commit `5884b8a`, also on 2026-12-28. GitHub's runners repeated
  all shards with hardware virtualization, and each test had the same result as in the fourth run. GitHub still marks
  [this run](https://github.com/blechschmidt/pallium/actions/runs/52357694283) as failed, because it had no free
  computer with macOS for the job `other-systems`, which has nothing to do with these tests. Since `6d8811a`, this job
  does not need one. In each of the next two runs, one test failed because it depended on the speed of the computer:
  `TestSeparateBrowser`, corrected by `ce5923e`, and `TestLabCommand/interrupt`, corrected by `30cc055`. In
  [the run of `30cc055`](https://github.com/blechschmidt/pallium/actions/runs/52368512508), all jobs passed, again with
  the same result for each test.
- **Later changes:** The profiles in YAML format (PRF-24 to PRF-26) came after these runs. GitHub repeats all 40 shards
  for every commit, see [the list of its runs](https://github.com/blechschmidt/pallium/actions/workflows/run-tests.yml).
- **Installation:** The group `installation` is not a part of these runs, because it depends on the servers of others.
  All of its eight shards passed, with commit `aa01a86` and again with `9fa0fe3`.
- **Network:** No virtual machine could reach another computer, because QEMU blocks all of its connections.
  `TestSmoke/network` in `test/vm` checks this from inside a machine.
- **Reboot timer:** All tests that route the whole traffic of a machine belong to the shards `bridge` and `routing`.
  They ran under `with-reboot-timer`, which was cancelled each time after a check of the connection. It never had to
  restart a machine.
- **Skipped tests:** These seven tests only make sense for one kind of user. The scenario is tested for the other one:

| Skipped test | Shard | Reason | Tested in |
|---|---|---|---|
| `TestExec/privileges` | `cli-root` | Root keeps its privileges in the session | `cli-user` |
| `TestRuntimeDirectory/not_logged_in` | `cli-user` | Only root can use the account of another user | `cli-root` |
| `TestSSH/tester/questions/executable_of_root` | `ssh` | Only root can run `ssh` as another user | `ssh`, as root |
| `TestLeaks/tester/ppp` | `leaks` | A PPP hop requires root privileges | `leaks`, as root |
| `TestGUI/no_server` | `gui-user` | Only root can remove the directory with the sockets of the X servers | `gui-root` |
| `TestFirefoxWrapper/files_of_root` | `audio-user` | It is about a program that runs as root | `audio-root` |
| `TestPaths/unchangeable` | `sandbox-root` | The sandbox does not restrict root | `sandbox-user` |

## Installation and distribution

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| INS-01 | Download the release binary, make it executable and run it | `README.md:38` | `dist/build.sh`, `dist/bootstrap.py` | `cmd/pallium`, `dist` | `integration.TestRelease/root/session`, `integration.TestRelease/tester/session` | pass |
| INS-02 | Verify the downloaded binary with `gh attestation verify` | `README.md:47` | `.github/workflows/deploy.yml` | – | manual | pass |
| INS-03 | Install from a clone with `sudo ./install.sh`, which requires root, detects the package manager and asks before each step | `README.md:55`, `install.sh:121` | `install.sh` | – | `integration.TestInstallScript/confirmation`, `integration.TestInstallScript/failures/not_root` | pass |
| INS-04 | The installer supports apk, yum, dnf, apt, apt-get, pacman and zypper | `install.sh:129` | `install.sh` | – | `integration.TestInstallScript/package_managers` | pass |
| INS-05 | The installer adds the external programs for the most common uses ([F52](#findings), [F54](#findings)) | `README.md:62`, `install.sh:320` | `install.sh` | – | `integration.TestInstallScript/dependencies` | pass |
| INS-06 | `install.sh --noconfirm` does not ask questions | `install.sh:25` | `install.sh` | – | `integration.TestInstallScript/noconfirm` | pass |
| INS-07 | `install.sh --dependencies-only` installs only the external programs | `install.sh:22` | `install.sh` | – | `integration.TestInstallScript/dependencies_only` | pass |
| INS-08 | `install.sh --no-dependencies` installs only pallium | `install.sh:23` | `install.sh` | – | `integration.TestInstallScript/no_dependencies` | pass |
| INS-09 | `install.sh --test-dependencies` is accepted. In the Python version, it has no effect. In Go, it installs what the tests need | `install.sh:24` | `install.sh` | – | `integration.TestInstallScript/test_dependencies` | pass |
| INS-10 | `install.sh --binary` installs the release binary, also without root, and asks for the directory | `install.sh:26` | `install.sh` | – | `integration.TestInstallScript/binary` | pass |
| INS-11 | The installer adds a Tor profile at `/etc/pallium/profiles/tor.json` that only root can read | `install.sh:222` | `install.sh` | – | `integration.TestInstallScript/default_profile` | pass |
| INS-12 | Install manually without root: `pip install .`, in Go `go build` | `README.md:66` | `setup.py` | `cmd/pallium`, `dist` | `TestManualInstallation` | pass |
| INS-13 | An installation as root adds the Bash completion and `/etc/pallium/profiles` | `setup.py:14` | `setup.py` | – | `integration.TestInstallScript/completion` | pass |
| INS-14 | A feature needs only its own external programs, and a missing program causes a clear error | `README.md:75` | `pallium/util.py`, `pallium/slirp.py`, `pallium/sandbox.py`, `pallium/hops/hop.py` | `internal/sysutil` | `TestLookupTool/missing`, `integration.TestSlirp/missing_program` | pass |
| INS-15 | Programs from the bundle take precedence over `PATH`, and Tor uses its bundled libraries | `pallium/util.py:534` | `pallium/util.py` | `internal/sysutil`, `internal/bundle`, `internal/session`, `internal/tunnel` | `TestLookupCompanion`, `TestUseBundle`, `TestUseBundledTor`, `integration.TestRelease/information` | pass |
| INS-16 | `dist/build.sh` without options builds a standalone binary. In Go, `go run ./dist/cmd/build` builds all files | `dist/build.sh:11` | `dist/build.sh` | `dist` | `integration.TestRelease/static` | pass |
| INS-17 | `dist/build.sh --bundle` adds the external programs and their licenses ([F54](#findings)) | `dist/build.sh:9` | `dist/build.sh` | `dist`, `internal/bundle`, `extra/licensing` | `integration.TestRelease/information` | pass |
| INS-18 | `dist/build.sh --dist` builds in a container with an old glibc. In Go, this is not necessary, because the executable is static | `dist/build.sh:5` | `dist/build.sh`, `dist/Dockerfile` | `dist` | `integration.TestRelease/static` | pass |
| INS-19 | `dist/build.sh --multiarch` builds for amd64, arm32v7, arm64v8, i386, ppc64le, riscv64 and s390x | `dist/build.sh:7`, `dist/build.sh:132` | `dist/build.sh`, `dist/Vagrantfile` | `dist` | ci | pass |
| INS-20 | `dist/build.sh --novirt` builds for all architectures without a virtual machine | `dist/build.sh:8` | `dist/build.sh` | `dist` | ci | pass |
| INS-21 | `dist/build.sh --install` is the entry point of the build container | `dist/build.sh:6` | `dist/build.sh` | – | – | dropped |
| INS-22 | Pushing a tag such as `v1.2.3` builds, attests and drafts a release | `.github/workflows/deploy.yml:4` | `.github/workflows/deploy.yml` | – | ci | pass |
| INS-23 | CI runs the tests on every push ([F51](#findings)) | `.github/workflows/run-tests.yml:2` | `.github/workflows/run-tests.yml` | – | ci | pass |
| INS-24 | Apart from the programs in the documentation, nothing has to be installed, not even tools such as `ip`, `nft`, `iptables`, `unshare`, `mount`, `dnsmasq` or `tcpdump` | `README.md:75` | `pallium/dhcp.py`, `pallium/debugging.py`, `pallium/slirp.py` | `cmd/pallium` | `TestExternalPrograms`, `TestDependencies`, `integration.TestWithoutPrograms` | pass |

INS-02 and INS-22 need a tag of this repository, because only GitHub can create an attestation or a draft of a release.
The first tag with the Go version was `v1.0.0-rc.1`. In
[its run](https://github.com/blechschmidt/pallium/actions/runs/52809079255), all jobs passed and created the draft. The
command in the README accepted the attestation of each file, and the files were identical to those that the computer of
the port had built from the same commit. The [complete runs](#complete-runs-of-the-integration-tests) include the first
one of INS-23. INS-21 is not necessary, because there is no build container any more.

The jobs `build` and `reproducibility` in [`build.yml`](../.github/workflows/build.yml) check INS-19 and INS-20. The
same commands also ran on the computer of the port: the files for all seven architectures are identical if somebody else
builds them, and each of them starts there, if necessary with the emulation of its processor by QEMU.

## Profiles, sessions and runtime behavior

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| PRF-01 | Select a profile by name: `~/.config/pallium/profiles/<name>.json` ([F14](#findings)) | `README.md:92`, `doc/overview.md:3` | `pallium/cmd.py`, `pallium/runtime.py` | `internal/config` | `TestProfileLocation/user`, `integration.TestProfiles/paths` | pass |
| PRF-02 | Select a profile by name as root: `/etc/pallium/profiles/<name>.json` | `README.md:92`, `doc/overview.md:4` | `pallium/cmd.py`, `pallium/runtime.py` | `internal/config` | `TestProfileLocation/root`, `integration.TestProfiles/paths` | pass |
| PRF-03 | Select a profile by path, if the argument contains `/` ([F13](#findings)) | `doc/examples.md:55`, `pallium/cmd.py:33` | `pallium/cmd.py` | `internal/config` | `TestProfileLocation/file`, `integration.TestProfiles/paths`, `integration.TestRun/command` | pass |
| PRF-04 | `exec` and `shell` read a profile from standard input if its name is `-` | `doc/examples.md:55`, `pallium/cmd.py:189` | `pallium/cmd.py` | `internal/cli` | `integration.TestExec/stdin_profile` | pass |
| PRF-05 | `exec` and `shell` accept a JSON object in place of the profile name | `pallium/cmd.py:183` | `pallium/cmd.py` | `internal/cli` | `integration.TestExec/inline_json` | pass |
| PRF-06 | The empty profile `{}` creates only the namespaces needed for connectivity | `doc/examples.md:56` | `pallium/profiles.py`, `pallium/hops/dummy.py` | `internal/session` | `integration.TestNoChain/root/with_dns`, `integration.TestNoChain/tester/with_dns`, `integration.TestNoChain/root/namespaces`, `integration.TestNoChain/tester/namespaces` | pass |
| PRF-07 | A session is the set of namespaces created by `run`. It lives as long as its command | `README.md:205` | `pallium/profiles.py`, `pallium/sandbox.py` | `internal/session` | `integration.TestRun/session_lifetime` | pass |
| PRF-08 | Sessions are numbered from 0, and commands use session 0 by default | `README.md:209` | `pallium/profiles.py` | `internal/session` | `integration.TestSessions/indexes` | pass |
| PRF-09 | Running a profile again without `--new-session` is an error ([F22](#findings)) | `README.md:208`, `pallium/profiles.py:649` | `pallium/profiles.py` | `internal/session` | `integration.TestSessions/already_running` | pass |
| PRF-10 | One session corresponds to one Tor circuit | `doc/overview.md:9` | `pallium/hops/tor.py` | `internal/tunnel` | `integration.TestTor/root/separate_sessions`, `integration.TestTor/tester/separate_sessions` | pass |
| PRF-11 | Runtime directory: `/run/pallium` for root, otherwise `pallium` in `$XDG_RUNTIME_DIR` or `/run/user/<uid>`, or else `/dev/shm/pallium-<uid>` | `pallium/runtime.py:10` | `pallium/runtime.py` | `internal/config` | `TestRuntimeDir`, `integration.TestRuntimeDirectory/location`, `integration.TestRuntimeDirectory/not_logged_in` | pass |
| PRF-12 | The names of profiles and sessions in the runtime directory are derived from a hash of the profile path | `pallium/profiles.py:298` | `pallium/profiles.py` | `internal/session` | `TestDirectoryNames`, `integration.TestRuntimeDirectory/files` | pass |
| PRF-13 | Session directory with `pid`, `mounts`, `state` and `netns/{fds,etc,pids}`, all with restricted permissions. Go needs no `mounts`, `netns/fds` and `netns/pids`. Instead, the `state` contains the paths of the network namespaces. New files are `lock`, which exists as long as the session, and the socket `control` | `pallium/profiles.py:640` | `pallium/profiles.py` | `internal/session` | `TestSessionFiles`, `TestFormerVersion`, `integration.TestRuntimeDirectory/files` | pass |
| PRF-14 | pallium refuses to run as a set-user-ID program and exits with 1 | `README.md:272`, `pallium/cmd.py:287` | `pallium/security.py`, `pallium/cmd.py` | `internal/security` | `TestIsSetuid`, `integration.TestSetuid` | pass |
| PRF-15 | Under `sudo`, the real user comes from `SUDO_UID` and `SUDO_GID` | `pallium/security.py:25` | `pallium/security.py` | `internal/security` | `TestRealUser`, `integration.TestAudio/default`, `integration.TestGUI/default` | pass |
| PRF-16 | pallium works without root privileges | `README.md:11`, `doc/FAQ.md:17` | `pallium/netns.py`, `pallium/sandbox.py` | `internal/netns`, `internal/supervisor` | `integration.TestUnprivileged/run` | pass |
| PRF-17 | Expected errors print `Error: <message>` and exit with 1 ([F12](#findings)) | `pallium/cmd.py:365` | `pallium/cmd.py`, `pallium/exceptions.py` | `internal/cli`, `internal/sysutil` | `TestCommandLine/user_error`, `TestPrintable`, `integration.TestMistakes` | pass |
| PRF-18 | `paths` in `/etc/pallium/global.json` overrides the location of external programs. The file must belong to root and must not be writable by others | `pallium/util.py:584` | `pallium/util.py` | `internal/config`, `internal/sysutil`, `internal/cli` | `TestGlobalConfig`, `TestLookupTool/global_config`, `TestDocumentedGlobal`, `TestDocumentedPrograms`, `integration.TestSlirp/global_config` | pass |
| PRF-19 | Temporary files are kept in a directory that is removed on exit | `pallium/util.py:466` | `pallium/util.py` | `internal/session`, `internal/tunnel` | `integration.TestCleanup`, `integration.TestTor/root/user`, `integration.TestTor/tester/user` | pass |
| PRF-20 | Everything is cleaned up after a normal exit, `SIGINT`, `SIGTERM` and a failed setup ([F46](#findings)) | `pallium/onexit.py:27`, `pallium/profiles.py:1277` | `pallium/onexit.py`, `pallium/profiles.py` | `internal/sysutil`, `internal/netns`, `internal/supervisor`, `internal/session` | `integration.TestCleanup`, `integration.TestSupervisorCleanup` | pass |
| PRF-21 | By default, only the network is isolated. Host files and the X11 socket stay available | `README.md:282`, `doc/examples.md:129` | `pallium/sandbox.py` | `internal/sandbox` | `integration.TestDefaultIsolation`, `integration.TestBitTorrent` | pass |
| PRF-22 | With `Profile.debug`, `tcpdump` records the traffic of every interface. In Go, this is the command `capture` of `debug --pyshell`, or the option `CaptureDir` of the Go package. It does not need `tcpdump` | `pallium/debugging.py:17` | `pallium/debugging.py`, `pallium/profiles.py` | `internal/session`, `internal/capture` | `integration.TestDebugCapture`, `integration.TestCapture` | pass |
| PRF-23 | Other systems than Linux are rejected | `pallium/cmd.py:355` | `pallium/cmd.py` | `cmd/pallium` | ci | pass |
| PRF-24 | A profile can be in YAML format. The extensions `.yml` and `.yaml` stand for YAML, and `.json` for JSON. In other files and on standard input, everything that does not start with `{` is YAML | – | – | `internal/config`, `internal/jsonconf` | `TestDecodeYAML`, `TestDecodeYAMLErrors`, `TestParseProfile/yaml`, `TestLoad/format`, `integration.TestProfiles/yaml`, `integration.TestExec/stdin_profile`, `integration.TestMistakes`, `integration.TestTorExamples/yaml/root`, `integration.TestTorExamples/yaml/tester` | pass |
| PRF-25 | If there are several files with the same name, `.yml` takes precedence over `.yaml`, and both take precedence over `.json`. The user gets to know which files have no effect | – | – | `internal/config`, `internal/cli` | `TestProfileFiles`, `TestIgnoredFiles`, `integration.TestProfiles/formats` | pass |
| PRF-26 | A session belongs to the name of its profile. All commands still find it after somebody has converted the file to another format | – | – | `internal/config`, `internal/session` | `TestSharedLocation`, `integration.TestSessions/converted_profile`, `integration.TestAPI/running` | pass |

The job `other-systems` in [`run-tests.yml`](../.github/workflows/run-tests.yml) checks PRF-23. It compiles pallium for
macOS and runs the same code as WebAssembly, because GitHub does not always have a free computer with macOS.

## Command line

### General

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| CLI-01 | pallium without a command prints the help and exits with 1 | `pallium/cmd.py:351` | `pallium/cmd.py` | `internal/cli` | `TestCommandLine/no_command`, `integration.TestInformation/help` | pass |
| CLI-02 | `-h`, `--help` for pallium and for each command | `pallium/cmd.py:293` | `pallium/cmd.py` | `internal/cli` | `TestCommandLine/help`, `integration.TestInformation/help` | pass |
| CLI-03 | `--loglevel` with `DEBUG`, `INFO` (default), `WARNING`, `ERROR` or `CRITICAL`, only before the command | `pallium/cmd.py:294` | `pallium/cmd.py` | `internal/cli` | `TestCommandLine/loglevel`, `integration.TestInformation/loglevel` | pass |
| CLI-04 | Usage errors exit with 2 | `pallium/cmd.py:347` | `pallium/cmd.py` | `internal/cli` | `TestCommandLine/usage_error`, `integration.TestOptions/mistakes` | pass |
| CLI-05 | Option syntax: `--session=1`, `-s1`, `-rs1`, unambiguous abbreviations such as `--new`, and options after the profile, except for `exec` | `pallium/cmd.py:347` | `pallium/cmd.py` | `internal/cli` | `TestParseArgs`, `integration.TestOptions` | pass |
| CLI-06 | Ctrl+C prints `Interrupted.` and exits with 130 | `pallium/cmd.py:255` | `pallium/cmd.py` | `internal/cli` | `integration.TestRun/interrupt`, `integration.TestExec/interrupt`, `integration.TestStop/interrupt`, `integration.TestCopy/interrupt`, `integration.TestMove/interrupt` | pass |
| CLI-07 | An unknown session or namespace index is an error | `pallium/profiles.py:359`, `pallium/cmd.py:221` | `pallium/profiles.py`, `pallium/cmd.py` | `internal/cli` | `integration.TestSessions/unknown_index` | pass |

### `run`

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| CLI-08 | `run <config>` | `README.md:202`, `pallium/cmd.py:299` | `pallium/cmd.py` | `internal/cli` | `integration.TestRun/command` | pass |
| CLI-09 | `run --quiet` ([F17](#findings)) | `README.md:213`, `pallium/cmd.py:300` | `pallium/cmd.py` | `internal/cli` | `integration.TestRun/quiet` | pass |
| CLI-10 | `run --new-session` | `README.md:208`, `pallium/cmd.py:301` | `pallium/cmd.py` | `internal/cli` | `integration.TestSessions/new_session` | pass |
| CLI-11 | `run --pid-file <file>` writes the PID of the init process of the last namespace | `pallium/cmd.py:302` | `pallium/cmd.py` | `internal/cli` | `integration.TestRun/pid_file` | pass |
| CLI-12 | `run` in a terminal and with piped standard input | `pallium/cmd.py:82` | `pallium/cmd.py` | `internal/cli` | `integration.TestRun/terminal`, `integration.TestRun/pipe` | pass |
| CLI-13 | `run` returns the exit status of the command ([F15](#findings)) | `pallium/cmd.py:88` | `pallium/cmd.py` | `internal/cli` | `integration.TestRun/exit_status` | pass |

### `shell`

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| CLI-14 | `shell <config>` opens `$SHELL` in the last namespace of a running session | `README.md:218`, `pallium/cmd.py:305` | `pallium/cmd.py` | `internal/cli` | `integration.TestShell/running_session` | pass |
| CLI-15 | `shell --one-shot` creates a new session | `README.md:219`, `pallium/cmd.py:308` | `pallium/cmd.py` | `internal/cli` | `integration.TestShell/one_shot` | pass |
| CLI-16 | `shell -r`, `--root`: real root, or root in the user namespace | `README.md:220`, `pallium/cmd.py:309` | `pallium/cmd.py` | `internal/cli` | `integration.TestShell/root` | pass |
| CLI-17 | `shell --namespace <index>`, also negative | `README.md:225`, `pallium/cmd.py:310` | `pallium/cmd.py` | `internal/cli` | `integration.TestShell/namespace` | pass |
| CLI-18 | `shell -s`, `--session <index>` | `README.md:210`, `pallium/cmd.py:307` | `pallium/cmd.py` | `internal/cli` | `integration.TestShell/session` | pass |
| CLI-19 | `shell --quiet` ([F17](#findings)) | `pallium/cmd.py:306` | `pallium/cmd.py` | `internal/cli` | `integration.TestShell/quiet` | pass |
| CLI-20 | `shell --pid-file <file>` | `pallium/cmd.py:311` | `pallium/cmd.py` | `internal/cli` | `integration.TestShell/pid_file` | pass |

### `exec`

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| CLI-21 | `exec <config> <command>`: everything after the profile belongs to the command ([F16](#findings)) | `README.md:230`, `pallium/cmd.py:316` | `pallium/cmd.py` | `internal/cli` | `integration.TestExec/command` | pass |
| CLI-22 | `exec <config> -- <command>`: one leading `--` is dropped | `tests/test_cli.py:15`, `pallium/cmd.py:321` | `pallium/cmd.py` | `internal/cli` | `TestParseArgs/double_dash`, `integration.TestOptions/exec` | pass |
| CLI-23 | `exec --one-shot` | `pallium/cmd.py:319` | `pallium/cmd.py` | `internal/cli` | `integration.TestExec/one_shot` | pass |
| CLI-24 | `exec -r`, `--root` | `doc/examples.md:53`, `pallium/cmd.py:320` | `pallium/cmd.py` | `internal/cli` | `integration.TestExec/root` | pass |
| CLI-25 | `exec --namespace <index>`, also negative | `pallium/cmd.py:322` | `pallium/cmd.py` | `internal/cli` | `integration.TestExec/namespace` | pass |
| CLI-26 | `exec -s`, `--session <index>` | `README.md:210`, `pallium/cmd.py:318` | `pallium/cmd.py` | `internal/cli` | `integration.TestExec/session` | pass |
| CLI-27 | `exec --quiet` ([F17](#findings)) | `pallium/cmd.py:317` | `pallium/cmd.py` | `internal/cli` | `integration.TestExec/quiet` | pass |
| CLI-28 | `exec --pid-file <file>` | `pallium/cmd.py:323` | `pallium/cmd.py` | `internal/cli` | `integration.TestExec/pid_file` | pass |
| CLI-29 | After reading the profile from `-`, `exec` reconnects standard input to the terminal. `shell` does the same | `pallium/cmd.py:193` | `pallium/cmd.py` | `internal/cli` | `integration.TestExec/stdin_profile_terminal` | pass |
| CLI-30 | `exec` without a command prints `Command required.` and exits with 1 | `pallium/cmd.py:178` | `pallium/cmd.py` | `internal/cli` | `TestCommandLine/exec_without_command`, `integration.TestOptions/exec` | pass |
| CLI-31 | `exec` returns the exit status of the command ([F15](#findings)) | `pallium/cmd.py:229` | `pallium/cmd.py` | `internal/cli` | `integration.TestExec/exit_status` | pass |

### `stop`

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| CLI-32 | `stop <config>` ends a session and its programs | `README.md:235`, `pallium/cmd.py:313` | `pallium/cmd.py` | `internal/cli` | `integration.TestStop/first_session` | pass |
| CLI-33 | `stop -s`, `--session <index>` | `README.md:210`, `pallium/cmd.py:314` | `pallium/cmd.py` | `internal/cli` | `integration.TestStop/session` | pass |

### `cp`

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| CLI-34 | `cp --from <config> <src> <dst>` copies from a sandbox to the host ([F21](#findings)) | `README.md:238`, `pallium/cmd.py:329` | `pallium/cmd.py` | `internal/cli`, `internal/transfer` | `integration.TestCopy/from_sandbox` | pass |
| CLI-35 | `cp --to <config> <src> <dst>` copies from the host to a sandbox | `README.md:241`, `pallium/cmd.py:330` | `pallium/cmd.py` | `internal/cli`, `internal/transfer` | `integration.TestCopy/to_sandbox` | pass |
| CLI-36 | `cp --from <config> <src> --to <config> <dst>` copies between two sandboxes | `README.md:240` | `pallium/cmd.py` | `internal/cli`, `internal/transfer` | `integration.TestCopy/between_sandboxes` | pass |
| CLI-37 | `cp -r`, `--recursive` copies directories | `README.md:239`, `pallium/cmd.py:328` | `pallium/cmd.py` | `internal/cli`, `internal/transfer` | `integration.TestCopy/recursive` | pass |
| CLI-38 | `cp -s`, `--session <index>`: one index for both sandboxes | `pallium/cmd.py:331` | `pallium/cmd.py` | `internal/cli`, `internal/transfer` | `integration.TestCopy/session` | pass |
| CLI-39 | `cp` without `--from` and `--to` copies on the host | `README.md:241` | `pallium/cmd.py` | `internal/cli`, `internal/transfer` | `integration.TestCopy/host` | pass |
| CLI-40 | `cp` into an existing directory keeps the file name | `pallium/cmd.py:116` | `pallium/cmd.py` | `internal/cli`, `internal/transfer` | `integration.TestCopy/into_directory` | pass |
| CLI-41 | `cp` and `mv` resolve paths of a sandbox inside its root directory ([F20](#findings)) | `pallium/cmd.py:110` | `pallium/cmd.py` | `internal/cli`, `internal/transfer` | `TestResolveInRoot`, `TestAccess`, `TestReplacedDirectory`, `integration.TestCopy/links`, `integration.TestFilesOfOtherUser` | pass |

### `mv`

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| CLI-42 | `mv --from <config> <src> <dst>` moves from a sandbox to the host | `README.md:244`, `pallium/cmd.py:336` | `pallium/cmd.py` | `internal/cli`, `internal/transfer` | `integration.TestMove/from_sandbox` | pass |
| CLI-43 | `mv --to <config> <src> <dst>` moves from the host to a sandbox | `README.md:244`, `pallium/cmd.py:337` | `pallium/cmd.py` | `internal/cli`, `internal/transfer` | `integration.TestMove/to_sandbox` | pass |
| CLI-44 | `mv --from <config> <src> --to <config> <dst>` moves between two sandboxes | `README.md:244` | `pallium/cmd.py` | `internal/cli`, `internal/transfer` | `integration.TestMove/between_sandboxes` | pass |
| CLI-45 | `mv -s`, `--session <index>`: one index for both sandboxes | `pallium/cmd.py:338` | `pallium/cmd.py` | `internal/cli`, `internal/transfer` | `integration.TestMove/session` | pass |
| CLI-46 | `mv` moves directories without a further option | `README.md:244` | `pallium/cmd.py` | `internal/cli`, `internal/transfer` | `integration.TestMove/directory` | pass |

### Other commands

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| CLI-47 | `list` prints all profiles and their sessions ([F12](#findings)) | `pallium/cmd.py:340` | `pallium/cmd.py` | `internal/cli` | `TestList`, `integration.TestInformation/list` | pass |
| CLI-48 | `licenses` prints the licenses of the bundled software ([F18](#findings)) | `pallium/cmd.py:345` | `pallium/cmd.py` | `internal/cli` | `TestLicenses`, `integration.TestInformation/licenses` | pass |
| CLI-49 | `debug` ([F18](#findings)) | `pallium/cmd.py:342` | `pallium/cmd.py` | `internal/cli` | `TestDebug`, `integration.TestInformation/debug` | pass |
| CLI-50 | `debug --pyshell` opens a Python shell. In Go, it opens a console with diagnostic commands instead | `pallium/cmd.py:343` | `pallium/cmd.py` | `internal/cli` | `TestDebug/pyshell`, `integration.TestInformation/pyshell` | pass |
| CLI-51 | Bash completion ([F19](#findings)) | `extra/completions/bash/pallium:7` | `extra/completions/bash/pallium` | `internal/cli` | `TestCompletion`, `integration.TestCompletion` | pass |

## Configuration properties

### Profile

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| CFG-01 | `network` | `README.md:154`, `pallium/config.py:244` | `pallium/config.py` | `internal/config` | `TestParseNetwork`, `integration.TestProfiles/chain` | pass |
| CFG-02 | `sandbox` | `README.md:111`, `pallium/config.py:245` | `pallium/config.py` | `internal/config` | `TestParseSandbox`, `integration.TestPaths`, `integration.TestVirtualUser` | pass |
| CFG-03 | `run` | `README.md:122`, `pallium/config.py:246` | `pallium/config.py` | `internal/config` | `TestParseRun`, `integration.TestRun/command` | pass |
| CFG-04 | `chain` at the top level, an alias of `network.chain` | `doc/overview.md:13`, `pallium/config.py:223` | `pallium/config.py` | `internal/config` | `TestParseNetwork/top_level_chain`, `integration.TestProfiles/chain` | pass |
| CFG-05 | `chain` and `network` together are an error | `pallium/config.py:233` | `pallium/config.py` | `internal/config` | `TestParseNetwork/chain_and_network`, `integration.TestMistakes` | pass |
| CFG-06 | `bridge` at the top level ([F02](#findings)) | `doc/overview.md:131` | `pallium/config.py` | `internal/config` | `TestParseNetwork/top_level_bridge`, `integration.TestMistakes` | pass |
| CFG-07 | Unknown properties ([F03](#findings), [F57](#findings)) | `pallium/config.py:86` | `pallium/config.py` | `internal/config`, `internal/cli` | `TestParseProfile/unknown_property`, `TestCommandLine/user_error`, `integration.TestMistakes` | pass |
| CFG-08 | A value of the wrong type is an error ([F04](#findings)) | `pallium/config.py:57`, `pallium/sandbox.py:570` | `pallium/config.py`, `pallium/sandbox.py`, `pallium/hops/hop.py` | `internal/config` | `TestParseProfile/wrong_type`, `integration.TestMistakes` | pass |
| CFG-09 | A profile can be parsed without starting programs or writing files ([F08](#findings)) | `pallium/config.py:73` | `pallium/config.py`, `pallium/sandbox.py`, `pallium/xpra.py` | `internal/config` | `TestParseProfile/no_side_effects`, `integration.TestMistakes` | pass |

### `run`

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| CFG-10 | `run.command` as a string runs through a shell | `README.md:123`, `pallium/config.py:207` | `pallium/config.py`, `pallium/cmd.py` | `internal/config` | `TestParseRun/string`, `integration.TestRun/shell_command` | pass |
| CFG-11 | `run.command` as an array | `pallium/config.py:207` | `pallium/config.py` | `internal/config` | `TestParseRun/array`, `integration.TestRun/command` | pass |
| CFG-12 | Without `run.command`, `$SHELL` is used, or `/usr/bin/sh` if it is not set | `README.md:204`, `pallium/config.py:199` | `pallium/config.py` | `internal/config` | `TestParseRun/default`, `integration.TestProfiles/default_command` | pass |
| CFG-13 | `"command": null` ([F11](#findings)) | `pallium/config.py:207` | `pallium/config.py` | `internal/config` | `TestParseRun/null`, `integration.TestProfiles/default_command` | pass |
| CFG-14 | `run.quiet` (default `false`) | `pallium/config.py:208` | `pallium/config.py` | `internal/config` | `integration.TestRun/quiet` | pass |

### `network`

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| CFG-15 | `network.chain` | `README.md:155`, `pallium/config.py:215` | `pallium/config.py` | `internal/config` | `TestParseNetwork/chain`, `integration.TestProfiles/chain` | pass |
| CFG-16 | `network.bridge` | `doc/examples.md:145`, `pallium/config.py:216` | `pallium/config.py` | `internal/config` | `TestParseNetwork/bridge`, `integration.TestProfileBridge/name` | pass |
| CFG-17 | `network.routes`: networks that the application can reach through the chain (default: all) | `pallium/config.py:217` | `pallium/config.py`, `pallium/profiles.py` | `internal/session` | `integration.TestRoutes` | pass |
| CFG-18 | `network.kill_switch` (default `true`): if a hop fails, traffic is blocked instead of bypassing it | `pallium/config.py:218`, `pallium/hops/hop.py:269` | `pallium/config.py`, `pallium/profiles.py` | `internal/network`, `internal/session`, `internal/tunnel` | `integration.TestNetworkSetup/kill_switch`, `integration.TestKillSwitch/root/enabled`, `integration.TestKillSwitch/tester/enabled`, `integration.TestKillSwitch/root/disabled`, `integration.TestKillSwitch/tester/disabled` | pass |
| CFG-19 | `network.outbound_interface`: use the routes of this interface ([F45](#findings)) | `pallium/config.py:219` | `pallium/config.py`, `pallium/profiles.py` | `internal/network`, `internal/netstack` | `integration.TestHostConfigurations/outbound_interface`, `integration.TestSlirp/outbound_interface`, `integration.TestProfileBridge/errors` | pass |
| CFG-20 | `network.force_slirp` (default `false`): use slirp as root, too | `pallium/config.py:220` | `pallium/config.py`, `pallium/profiles.py` | `internal/slirp` | `integration.TestSlirp/forced_as_root` | pass |
| CFG-21 | `network.port_forwarding.local` with `tcp://<host_ip>:<host_port>:<guest_ip>:<guest_port>` | `pallium/config.py:185`, `tests/test_cli.py:161` | `pallium/config.py`, `pallium/profiles.py`, `pallium/slirp.py` | `internal/forward`, `internal/relay` | `TestRunSlowReceiver`, `integration.TestPortForwarding/tcp`, `integration.TestPortForwarding/last_answer` | pass |
| CFG-22 | `network.port_forwarding.local` with `udp://` | `pallium/config.py:153` | `pallium/config.py`, `pallium/profiles.py`, `pallium/slirp.py` | `internal/forward` | `integration.TestPortForwarding/udp`, `integration.TestSilentClients` | pass |
| CFG-23 | Port forwarding to a loopback address in the sandbox | `pallium/profiles.py:889` | `pallium/profiles.py` | `internal/forward` | `integration.TestPortForwarding/loopback_guest` | pass |
| CFG-24 | Port forwarding in every network mode ([F44](#findings)) | `pallium/slirp.py:49` | `pallium/slirp.py`, `pallium/profiles.py` | `internal/forward` | `integration.TestPortForwarding/modes` | pass |
| CFG-25 | Invalid port forwardings are rejected ([F10](#findings)) | `pallium/config.py:156` | `pallium/config.py` | `internal/config` | `TestParsePortForwarding/invalid`, `integration.TestMistakes` | pass |

### `network.bridge`

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| CFG-26 | `name` | `doc/overview.md:135` | `pallium/config.py`, `pallium/profiles.py` | `internal/network` | `integration.TestBridge/name`, `integration.TestProfileBridge/name` | pass |
| CFG-27 | Without `name`, a name is generated. In Go, all generated names of interfaces are the first unused ones of `pallium0`, `pallium1` and so on instead of a hash, so a firewall rule can refer to `pallium*` | `pallium/config.py:121`, `pallium/profiles.py:1257` | `pallium/config.py`, `pallium/profiles.py` | `internal/network` | `integration.TestBridge/generated_name`, `integration.TestProfileBridge/generated_name` | pass |
| CFG-28 | `dhcp` (default `false`) | `doc/overview.md:136` | `pallium/config.py`, `pallium/profiles.py`, `pallium/dhcp.py` | `internal/dhcp` | `integration.TestBridge/dhcp`, `integration.TestProfileBridge/dhcp` | pass |
| CFG-29 | `routes` (default: none) | `doc/overview.md:137` | `pallium/config.py`, `pallium/profiles.py` | `internal/network` | `integration.TestBridge/routes`, `integration.TestProfileBridge/routes` | pass |
| CFG-30 | `eth_bridge`: an additional Ethernet bridge that connects existing devices ([F64](#findings)) | `pallium/config.py:116`, `pallium/profiles.py:1105` | `pallium/config.py`, `pallium/profiles.py` | `internal/network` | `integration.TestBridge/eth_bridge`, `integration.TestProfileBridge/eth_bridge` | pass |
| CFG-31 | `eth_bridge.devices` | `pallium/config.py:103` | `pallium/config.py`, `pallium/profiles.py` | `internal/network` | `integration.TestBridge/eth_bridge`, `integration.TestProfileBridge/eth_bridge` | pass |
| CFG-32 | `eth_bridge.name` (default: a generated name, in Go such as `pallium-br0`) | `pallium/config.py:103`, `pallium/profiles.py:1108` | `pallium/config.py`, `pallium/profiles.py` | `internal/network` | `integration.TestBridge/eth_bridge_name`, `integration.TestProfileBridge/eth_bridge_name` | pass |
| CFG-33 | `reserved_bypass` (default `true`): private and reserved addresses do not use the bridge | `pallium/config.py:117`, `pallium/profiles.py:1087` | `pallium/config.py`, `pallium/profiles.py`, `pallium/util.py` | `internal/network`, `internal/session` | `TestIsReserved`, `TestCheckSupport`, `integration.TestBridge/reserved_bypass`, `integration.TestProfileBridge/reserved_bypass` | pass |

### `sandbox`

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| CFG-34 | `virtuser` as a string | `doc/overview.md:104` | `pallium/sandbox.py`, `pallium/virtuser.py` | `internal/config` | `TestParseSandbox/virtuser_string`, `integration.TestVirtualUser/skeleton` | pass |
| CFG-35 | `virtuser.name` | `doc/overview.md:108` | `pallium/sandbox.py`, `pallium/virtuser.py` | `internal/config` | `TestParseSandbox/virtuser_object`, `integration.TestVirtualUser/identity`, `integration.TestVirtualUser/no_skeleton` | pass |
| CFG-36 | `virtuser.skeleton` (default `/etc/skel`) | `doc/overview.md:109` | `pallium/sandbox.py`, `pallium/virtuser.py` | `internal/sandbox` | `integration.TestVirtualUser/skeleton` | pass |
| CFG-37 | `"skeleton": false` creates an empty home | `pallium/virtuser.py:27`, `tests/test_cli.py:109` | `pallium/sandbox.py`, `pallium/virtuser.py` | `internal/sandbox` | `integration.TestVirtualUser/no_skeleton`, `TestPrepareHome` | pass |
| CFG-38 | `virtuser` with the value `$tmp`: the home exists only in memory, and also contains the skeleton ([F38](#findings)) | `doc/overview.md:119` | `pallium/sandbox.py`, `pallium/virtuser.py` | `internal/sandbox` | `integration.TestVirtualUser/temporary` | pass |
| CFG-39 | `gui` with `true` | `README.md:262` | `pallium/sandbox.py`, `pallium/xpra.py` | `internal/gui` | `integration.TestGUI/xpra` | pass |
| CFG-40 | `gui` with `"xpra"`, the same as `true` | `pallium/sandbox.py:445` | `pallium/sandbox.py`, `pallium/xpra.py` | `internal/config`, `internal/gui` | `TestParseSandbox/gui`, `integration.TestGUI/xpra` | pass |
| CFG-41 | `gui` with `"expose"`: make the X11 socket of the host available ([F43](#findings)) | `pallium/sandbox.py:448` | `pallium/sandbox.py` | `internal/gui` | `integration.TestGUI/expose` | pass |
| CFG-42 | `audio` ([F34](#findings)) | `README.md:262` | `pallium/sandbox.py`, `pallium/audio.py` | `internal/audio` | `integration.TestAudio` | pass |
| CFG-43 | `gvisor` | `README.md:112` | `pallium/sandbox.py` | `internal/gvisor`, `internal/netns`, `internal/sandbox` | `integration.TestGVisor/kernel` | pass |
| CFG-44 | `paths.mode` with `"append"` (default): rules extend the default rules of a virtual user | `pallium/sandbox.py:586` | `pallium/sandbox.py` | `internal/sandbox` | `TestPathRules/append`, `integration.TestProfiles/path_rules` | pass |
| CFG-45 | `paths.mode` with `"base"`: rules start with an empty file system | `pallium/sandbox.py:587` | `pallium/sandbox.py` | `internal/sandbox` | `TestPathRules/base`, `integration.TestPaths/base_mode` | pass |
| CFG-46 | `paths.bind`: list of `[target, source]` | `README.md:117`, `doc/examples.md:98` | `pallium/sandbox.py` | `internal/sandbox` | `integration.TestPaths/bind` | pass |
| CFG-47 | `paths.whitelist`, also with patterns such as `/dev/video*` | `doc/examples.md:74` | `pallium/sandbox.py` | `internal/sandbox` | `integration.TestPaths/whitelist`, `TestFind` | pass |
| CFG-48 | `paths.blacklist`, for files, too ([F37](#findings)) | `pallium/sandbox.py:59` | `pallium/sandbox.py` | `internal/sandbox` | `TestPathRules`, `TestRandomRules`, `integration.TestPaths/blacklist`, `integration.TestExcludedFiles` | pass |
| CFG-49 | `paths.fsmount`: list of `[target, file system type]` | `pallium/sandbox.py:104` | `pallium/sandbox.py` | `internal/sandbox` | `integration.TestPaths/fsmount` | pass |
| CFG-50 | Invalid values of `gui` and `paths.mode`, unknown kinds of path rules and malformed rules are errors ([F56](#findings)) | `pallium/sandbox.py:449`, `pallium/sandbox.py:591`, `pallium/sandbox.py:607`, `pallium/sandbox.py:86` | `pallium/sandbox.py` | `internal/config` | `TestParseSandbox/invalid`, `integration.TestMistakes` | pass |
| CFG-51 | `files`, the documented name of `paths` ([F01](#findings)) | `doc/overview.md:94`, `doc/examples.md:12` | `pallium/sandbox.py` | `internal/config` | `TestParseSandbox/files`, `integration.TestProfiles/path_rules` | pass |
| CFG-52 | `unpriv_user_ns`: `false` prevents the creation of user namespaces with seccomp ([F41](#findings)). By default, they are possible, but no mount namespaces if `paths` excludes files that programs could move. `true` permits all of them | `pallium/sandbox.py:619`, `pallium/sandbox.py:539` | `pallium/sandbox.py` | `internal/config`, `internal/netns`, `internal/sandbox` | `TestParseSandbox`, `TestMountNamespaceFilter`, `TestExcluded`, `integration.TestUserNamespaceFilter`, `integration.TestExcludedFiles/mount_namespace`, `integration.TestExcludedFiles/browser` | pass |
| CFG-53 | `workdir` | `pallium/sandbox.py:620` | `pallium/sandbox.py` | `internal/session`, `internal/sandbox` | `integration.TestExec/workdir`, `integration.TestPaths/workdir` | pass |
| CFG-54 | `hostname` (default `pallium`) | `pallium/sandbox.py:621` | `pallium/sandbox.py` | `internal/session`, `internal/sandbox` | `integration.TestExec/inline_json`, `integration.TestVirtualUser/hostname` | pass |
| CFG-55 | The application inherits the environment. Only the Python API can change this, with `env` and `inherit_env`. In Go, the field `Env` of the command does so | `pallium/sandbox.py:407` | `pallium/sandbox.py` | `internal/session`, `pkg/pallium` | `integration.TestExec/command`, `integration.TestAPI/run` | pass |
| CFG-56 | `user`: the user of the system who runs the applications. The Python version has only an attribute for it, but no property ([F36](#findings)) | `README.md:287`, `pallium/profiles.py:113` | `pallium/profiles.py`, `pallium/sandbox.py` | `internal/config`, `internal/sandbox` | `TestParseSandbox/other/user`, `integration.TestRealUser/identity` | pass |

## Hops

### Common behavior

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| HOP-01 | `type` selects the hop, regardless of case | `doc/overview.md:13`, `pallium/hops/hop.py:140` | `pallium/hops/hop.py` | `internal/hops` | `TestParseHop/type`, `integration.TestProfiles/chain`, `integration.TestSOCKS/root/version_4`, `integration.TestSOCKS/tester/version_4` | pass |
| HOP-02 | An unknown or missing `type` is an error ([F05](#findings)) | `pallium/hops/hop.py:141` | `pallium/hops/hop.py` | `internal/hops` | `TestParseHop/unknown_type`, `integration.TestMistakes` | pass |
| HOP-03 | Internal hop classes cannot be selected ([F06](#findings)) | `pallium/hops/hop.py:133` | `pallium/hops/hop.py`, `pallium/hops/socks.py`, `pallium/hops/socksapp.py` | `internal/hops` | `TestParseHop/internal_type`, `integration.TestMistakes` | pass |
| HOP-04 | `dns` with IP addresses, which override the servers of the hop ([F55](#findings)) | `doc/overview.md:29` | `pallium/hops/hop.py`, `pallium/resolvconf.py` | `internal/session`, `internal/dns` | `TestChooseServers`, `integration.TestDNS/root/udp`, `integration.TestDNS/tester/udp` | pass |
| HOP-05 | `dns` with `tcp://<ip>`, optionally with a port: queries are forwarded over TCP ([F32](#findings)) | `doc/overview.md:29` | `pallium/hops/hop.py`, `pallium/dnsproxy.py` | `internal/session`, `internal/dns` | `TestTCPProxy`, `TestExchangeMessages`, `integration.TestDNS/root/tcp`, `integration.TestDNS/tester/tcp` | pass |
| HOP-06 | `dns` with both kinds of servers | `pallium/hops/hop.py:119` | `pallium/hops/hop.py`, `pallium/dnsproxy.py` | `internal/session`, `internal/dns` | `integration.TestDNS/root/mixed`, `integration.TestDNS/tester/mixed` | pass |
| HOP-07 | Without `dns`, the servers provided by a hop are used in the next namespace | `doc/overview.md:29`, `pallium/hops/hop.py:312` | `pallium/hops/hop.py`, `pallium/resolvconf.py` | `internal/session`, `internal/dns` | `integration.TestTor/root/dns/propagation`, `integration.TestTor/tester/dns/propagation` | pass |
| HOP-08 | `quiet` for a single hop | `pallium/hops/hop.py:95` | `pallium/hops/hop.py` | `internal/hops`, `internal/tunnel` | `TestParseHop/quiet`, `TestQuietQuestions`, `integration.TestSOCKS/root/quiet`, `integration.TestSOCKS/tester/quiet` | pass |
| HOP-09 | `providing_routes` ([F07](#findings)) | `pallium/hops/hop.py:104` | `pallium/hops/hop.py` | `internal/hops` | `TestParseHop/providing_routes`, `integration.TestMistakes` | pass |
| HOP-10 | Several hops form a chain: the last hop is reached through all previous ones | `README.md:139` | `pallium/profiles.py`, `pallium/hops/hop.py` | `internal/session` | `integration.TestChain/root/order`, `integration.TestChain/tester/order` | pass |
| HOP-11 | A dummy hop is added to every chain and becomes the namespace of the application. This is not necessary if the last hop is already a dummy. In Go, it must not have the property `dns` either, whose servers are for the next namespace | `pallium/profiles.py:101` | `pallium/profiles.py`, `pallium/hops/dummy.py` | `internal/session` | `TestCompleteChain`, `integration.TestNoChain` | pass |
| HOP-12 | `dummy`: a namespace that only forwards traffic | `pallium/hops/dummy.py:7` | `pallium/hops/dummy.py` | `internal/hops` | `integration.TestChain/root/dummy`, `integration.TestChain/tester/dummy` | pass |

### OpenVPN

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| HOP-13 | `openvpn` | `doc/overview.md:35` | `pallium/hops/openvpn.py` | `internal/hops`, `internal/tunnel` | `integration.TestOpenVPN/root/udp`, `integration.TestOpenVPN/tester/udp` | pass |
| HOP-14 | `config` | `doc/overview.md:36` | `pallium/hops/openvpn.py` | `internal/tunnel` | `TestAdaptOpenVPN`, `integration.TestOpenVPN/root/udp`, `integration.TestOpenVPN/tester/udp`, `integration.TestOpenVPN/root/options/files`, `integration.TestOpenVPN/tester/options/files` | pass |
| HOP-15 | `username` ([F30](#findings)) | `doc/overview.md:37` | `pallium/hops/openvpn.py` | `internal/tunnel` | `TestOpenVPNControl/no_username`, `integration.TestOpenVPN/root/password`, `integration.TestOpenVPN/tester/password`, `integration.TestOpenVPN/root/questions`, `integration.TestOpenVPN/tester/questions` | pass |
| HOP-16 | `password` | `doc/overview.md:38` | `pallium/hops/openvpn.py` | `internal/tunnel` | `TestOpenVPNControl/no_password`, `integration.TestOpenVPN/root/password`, `integration.TestOpenVPN/tester/password`, `integration.TestOpenVPN/root/questions`, `integration.TestOpenVPN/tester/questions` | pass |
| HOP-17 | `openvpn_path` | `doc/overview.md:39` | `pallium/hops/openvpn.py` | `internal/tunnel` | `integration.TestOpenVPN/root/openvpn_path`, `integration.TestOpenVPN/tester/openvpn_path` | pass |
| HOP-18 | `timeout` in seconds (default 60) | `pallium/hops/openvpn.py:16` | `pallium/hops/openvpn.py` | `internal/tunnel` | `integration.TestOpenVPN/root/timeout`, `integration.TestOpenVPN/tester/timeout` | pass |
| HOP-19 | DNS servers pushed by the server are used | `pallium/hops/openvpn.py:85` | `pallium/hops/openvpn.py`, `pallium/resolvconf.py` | `internal/tunnel` | `integration.TestOpenVPN/root/pushed_dns`, `integration.TestOpenVPN/tester/pushed_dns` | pass |
| HOP-20 | IPv6 through the tunnel | `tests/test_api.py:288` | `pallium/hops/openvpn.py` | `internal/tunnel` | `integration.TestOpenVPN/root/udp`, `integration.TestOpenVPN/tester/udp` | pass |
| HOP-21 | OpenVPN over TCP, as required behind Tor | `README.md:134` | `pallium/hops/openvpn.py` | `internal/tunnel` | `integration.TestOpenVPN/root/tcp`, `integration.TestOpenVPN/tester/tcp`, `integration.TestTor/root/chain/before_OpenVPN`, `integration.TestTor/tester/chain/before_OpenVPN` | pass |
| HOP-22 | Wrong credentials cause an error | `pallium/hops/openvpn.py:69` | `pallium/hops/openvpn.py` | `internal/tunnel` | `integration.TestOpenVPN/root/wrong_password`, `integration.TestOpenVPN/tester/wrong_password` | pass |
| HOP-70 | The session continues after an interruption of the connection to the server, possibly with other DNS servers. In Go, this also works if openvpn has to look up the name of its server again, or changes to another server | `pallium/hops/openvpn.py:85` | `pallium/hops/openvpn.py`, `pallium/resolvconf.py` | `internal/tunnel`, `internal/network`, `internal/session` | `TestFollowServers`, `TestProvider`, `TestUplinkServers`, `integration.TestKeepRoutes`, `integration.TestOpenVPN/root/reconnection`, `integration.TestOpenVPN/tester/reconnection` | pass |

### SOCKS

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| HOP-23 | `socks` ([F59](#findings)) | `doc/overview.md:48` | `pallium/hops/socks.py` | `internal/hops`, `internal/tunnel`, `internal/proxy`, `internal/netstack` | `integration.TestSOCKS/root/egress`, `integration.TestSOCKS/tester/egress` | pass |
| HOP-24 | `address` (default port 1080) ([F09](#findings)) | `doc/overview.md:49`, `pallium/hops/socks.py:77` | `pallium/hops/socks.py`, `pallium/util.py` | `internal/hops` | `TestParseHop/address`, `integration.TestSOCKS/root/egress`, `integration.TestSOCKS/tester/egress` | pass |
| HOP-25 | `username` | `doc/overview.md:50` | `pallium/hops/socks.py` | `internal/hops`, `internal/proxy` | `integration.TestSOCKS/root/authentication`, `integration.TestSOCKS/tester/authentication` | pass |
| HOP-26 | `password` ([F31](#findings)) | `doc/overview.md:51` | `pallium/hops/socks.py` | `internal/hops`, `internal/proxy` | `TestProxyURL`, `integration.TestSOCKS/root/authentication`, `integration.TestSOCKS/tester/authentication` | pass |
| HOP-27 | `tun2socks_path`. In Go, the program is only used if the profile or the global configuration contains its path | `doc/overview.md:52` | `pallium/hops/socks.py` | `internal/tunnel` | `TestTun2socksCommand`, `integration.TestSOCKS/root/tun2socks_path`, `integration.TestSOCKS/tester/tun2socks_path` | pass |
| HOP-28 | `version` (default 5) | `pallium/hops/socks.py:79` | `pallium/hops/socks.py` | `internal/hops`, `internal/proxy`, `internal/tunnel` | `TestConnect`, `TestProxyURL/socks_version`, `TestProxyServer`, `integration.TestSOCKS/root/version_4`, `integration.TestSOCKS/tester/version_4` | pass |
| HOP-29 | UDP through the proxy, for DNS servers without `tcp://` | `doc/overview.md:43`, `tests/test_api.py:302` | `pallium/hops/socks.py` | `internal/netstack`, `internal/proxy` | `TestProxyUDP`, `integration.TestSOCKS/root/udp_dns`, `integration.TestSOCKS/tester/udp_dns` | pass |

### HTTP

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| HOP-30 | `http`, with the `CONNECT` method ([F59](#findings)) | `README.md:23`, `doc/overview.md:61` | `pallium/hops/socks.py` | `internal/hops`, `internal/tunnel`, `internal/proxy`, `internal/netstack` | `integration.TestHTTPProxy/root/egress`, `integration.TestHTTPProxy/tester/egress` | pass |
| HOP-31 | `address` (default port 3128) ([F09](#findings)) | `doc/overview.md:62`, `pallium/hops/socks.py:84` | `pallium/hops/socks.py`, `pallium/util.py` | `internal/hops` | `TestParseHop/address`, `integration.TestHTTPProxy/root/egress`, `integration.TestHTTPProxy/tester/egress` | pass |
| HOP-32 | `username` | `doc/overview.md:63` | `pallium/hops/socks.py` | `internal/hops`, `internal/proxy` | `integration.TestHTTPProxy/root/authentication`, `integration.TestHTTPProxy/tester/authentication` | pass |
| HOP-33 | `password` ([F31](#findings)) | `doc/overview.md:64` | `pallium/hops/socks.py` | `internal/hops`, `internal/proxy` | `TestProxyURL`, `integration.TestHTTPProxy/root/authentication`, `integration.TestHTTPProxy/tester/authentication` | pass |
| HOP-34 | `tun2socks_path`, see HOP-27 | `doc/overview.md:65` | `pallium/hops/socks.py` | `internal/tunnel` | `TestTun2socksCommand`, `integration.TestHTTPProxy/root/tun2socks_path`, `integration.TestHTTPProxy/tester/tun2socks_path` | pass |

### Tor

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| HOP-35 | `tor` | `doc/overview.md:74` | `pallium/hops/tor.py`, `pallium/tor.py` | `internal/tunnel` | `integration.TestTor/root/exit_address`, `integration.TestTor/tester/exit_address` | pass |
| HOP-36 | `user` ([F33](#findings)) | `doc/overview.md:75` | `pallium/hops/tor.py`, `pallium/sysutil.py` | `internal/tunnel` | `integration.TestTor/root/user`, `integration.TestTor/tester/user` | pass |
| HOP-37 | `tor_args` | `doc/overview.md:76` | `pallium/hops/tor.py` | `internal/tunnel` | `TestTorCommand/args`, `integration.TestTor/root/unreachable_network/wrong_argument`, `integration.TestTor/tester/unreachable_network/wrong_argument` | pass |
| HOP-38 | `tor_path` | `doc/overview.md:77` | `pallium/hops/tor.py` | `internal/tunnel` | `integration.TestTor/root/tor_path`, `integration.TestTor/tester/tor_path` | pass |
| HOP-39 | The next namespace gets a DNS server that resolves `.onion` names | `doc/overview.md:79` | `pallium/hops/tor.py` | `internal/tunnel`, `internal/session`, `internal/dns` | `integration.TestTor/root/onion_service`, `integration.TestTor/tester/onion_service` | pass |
| HOP-40 | `timeout` in seconds (default 300) | `pallium/hops/tor.py:37` | `pallium/hops/tor.py`, `pallium/tor.py` | `internal/tunnel` | `TestTorReadiness/timeout`, `integration.TestTor/root/unreachable_network/timeout`, `integration.TestTor/tester/unreachable_network/timeout` | pass |
| HOP-41 | `circuit_build_timeout` in seconds (default 60) | `pallium/hops/tor.py:37` | `pallium/hops/tor.py`, `pallium/tor.py` | `internal/tunnel` | `TestTorReadiness/circuit_build_timeout`, `integration.TestTor/root/unreachable_network/timeout`, `integration.TestTor/tester/unreachable_network/timeout` | pass |
| HOP-42 | `builtin_dns` (default `true`) | `pallium/hops/tor.py:37` | `pallium/hops/tor.py` | `internal/tunnel` | `TestTorCommand/builtin_dns`, `integration.TestTor/root/dns/builtin_dns`, `integration.TestTor/tester/dns/builtin_dns` | pass |
| HOP-43 | `onion_support` (default `true`) | `pallium/hops/tor.py:37` | `pallium/hops/tor.py` | `internal/tunnel` | `TestTorCommand/onion_support`, `integration.TestTor/root/onion_service`, `integration.TestTor/tester/onion_service` | pass |

### SSH

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| HOP-44 | `ssh` | `doc/overview.md:19` | `pallium/hops/ssh.py`, `pallium/hops/socksapp.py` | `internal/tunnel` | `integration.TestSSH/root/egress`, `integration.TestSSH/tester/egress`, `integration.TestSSH/root/questions`, `integration.TestSSH/tester/questions` | pass |
| HOP-45 | `destination` in the form `[user@]host` | `pallium/hops/ssh.py:9` | `pallium/hops/ssh.py` | `internal/tunnel` | `TestSSHCommand/destination`, `integration.TestSSH/root/egress`, `integration.TestSSH/tester/egress` | pass |
| HOP-46 | `user`: as root, the local user that runs `ssh` | `pallium/hops/ssh.py:10` | `pallium/hops/ssh.py`, `pallium/hops/socksapp.py` | `internal/tunnel` | `integration.TestSSH/root/local_user`, `integration.TestSSH/tester/local_user` | pass |
| HOP-47 | `ssh_args` | `pallium/hops/ssh.py:11` | `pallium/hops/ssh.py` | `internal/tunnel` | `TestSSHCommand/args`, `integration.TestSSH/root/error_output`, `integration.TestSSH/tester/error_output` | pass |
| HOP-48 | `timeout` in seconds (default 30) ([F27](#findings)) | `pallium/hops/ssh.py:12` | `pallium/hops/ssh.py`, `pallium/hops/socksapp.py` | `internal/tunnel` | `integration.TestSSH/root/timeout`, `integration.TestSSH/tester/timeout` | pass |
| HOP-49 | Without root, `ssh` uses the home directory and the keys of the real user ([F61](#findings)) | `pallium/hops/ssh.py:28` | `pallium/hops/ssh.py` | `internal/tunnel` | `integration.TestSSH/root/real_home`, `integration.TestSSH/tester/real_home`, `integration.TestSSH/root/configuration_of_root`, `integration.TestSSH/tester/configuration_of_root` | pass |
| HOP-50 | If `ssh` fails, the error contains its output | `pallium/hops/socksapp.py:98` | `pallium/hops/socksapp.py` | `internal/tunnel` | `integration.TestSSH/root/error_output`, `integration.TestSSH/tester/error_output` | pass |

### WireGuard

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| HOP-51 | `wireguard`, with the implementation in the kernel | `doc/overview.md:83` | `pallium/hops/wireguard.py` | `internal/tunnel` | `integration.TestWireGuard/root/egress`, `integration.TestWireGuard/tester/egress`, `integration.TestWireGuard/root/cleanup`, `integration.TestWireGuard/tester/cleanup` | pass |
| HOP-52 | `config` | `doc/overview.md:88` | `pallium/hops/wireguard.py` | `internal/tunnel` | `integration.TestWireGuard/root/egress`, `integration.TestWireGuard/tester/egress` | pass |
| HOP-53 | `[Interface]` with `PrivateKey`, `Address` and `DNS` | `pallium/hops/wireguard.py:31` | `pallium/hops/wireguard.py` | `internal/wireguard` | `TestParseFile/interface`, `integration.TestWireGuard/root/egress`, `integration.TestWireGuard/tester/egress`, `integration.TestWireGuard/root/dns`, `integration.TestWireGuard/tester/dns` | pass |
| HOP-54 | `[Peer]` with `PublicKey`, `PresharedKey`, `Endpoint` and `AllowedIPs` | `pallium/hops/wireguard.py:40` | `pallium/hops/wireguard.py` | `internal/wireguard` | `TestParseFile/peer`, `integration.TestWireGuard/root/egress`, `integration.TestWireGuard/tester/egress`, `integration.TestWireGuard/root/optional_keys`, `integration.TestWireGuard/tester/optional_keys` | pass |
| HOP-55 | `DNS` in the file is used unless the hop has a `dns` property ([F26](#findings)) | `pallium/hops/wireguard.py:34` | `pallium/hops/wireguard.py` | `internal/tunnel` | `integration.TestWireGuard/root/dns`, `integration.TestWireGuard/tester/dns` | pass |
| HOP-56 | WireGuard after another hop and without root ([F24](#findings)) | `pallium/hops/wireguard.py:48` | `pallium/hops/wireguard.py` | `internal/tunnel` | `integration.TestWireGuard/root/second_hop`, `integration.TestWireGuard/tester/second_hop` | pass |
| HOP-57 | Other valid WireGuard files ([F25](#findings)) | `pallium/hops/wireguard.py:33` | `pallium/hops/wireguard.py` | `internal/wireguard` | `TestParseFile/optional_keys`, `TestParseFile/several_peers`, `integration.TestWireGuard/root/optional_keys`, `integration.TestWireGuard/tester/optional_keys`, `integration.TestWireGuard/root/endpoint_name`, `integration.TestWireGuard/tester/endpoint_name` | pass |

### Script

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| HOP-58 | `script`: a script sets up the network interface | `README.md:26`, `pallium/hops/script.py:9` | `pallium/hops/script.py` | `internal/tunnel` | `integration.TestScriptHop/root/egress`, `integration.TestScriptHop/tester/egress`, `integration.TestScriptHop/root/second_hop`, `integration.TestScriptHop/tester/second_hop` | pass |
| HOP-59 | `path` as a string | `extra/scripts/openconnect:9` | `pallium/hops/script.py` | `internal/tunnel` | `integration.TestScriptHop/root/properties`, `integration.TestScriptHop/tester/properties`, `integration.TestExamples/openconnect/root`, `integration.TestExamples/openconnect/tester` | pass |
| HOP-60 | `path` as an array with arguments | `pallium/hops/script.py:21` | `pallium/hops/script.py` | `internal/tunnel` | `integration.TestScriptHop/root/properties`, `integration.TestScriptHop/tester/properties` | pass |
| HOP-61 | All other properties become environment variables named `PALLIUM_SCRIPT_<NAME>` ([F28](#findings)) | `extra/scripts/openconnect:17` | `pallium/hops/script.py` | `internal/tunnel` | `TestScriptEnvironment`, `integration.TestScriptHop/root/properties`, `integration.TestScriptHop/tester/properties` | pass |
| HOP-62 | `interface` (default `tun0`): the device that the kill switch protects | `pallium/hops/script.py:26` | `pallium/hops/script.py` | `internal/tunnel` | `integration.TestScriptHop/root/interface`, `integration.TestScriptHop/tester/interface`, `integration.TestScriptHop/root/removal/kill_switch`, `integration.TestScriptHop/tester/removal/kill_switch` | pass |
| HOP-63 | The `resolv.conf` written by the script is used in the next namespace, also after later changes | `pallium/hops/script.py:30` | `pallium/hops/script.py` | `internal/tunnel`, `internal/session` | `TestProviderOwnServers`, `integration.TestScriptHop/root/resolv_conf`, `integration.TestScriptHop/tester/resolv_conf` | pass |
| HOP-69 | The script reads the standard input of pallium, for example a password. It must end, but can leave programs in the background | `extra/scripts/openconnect:22` | `pallium/hops/script.py` | `internal/tunnel`, `internal/session` | `integration.TestScriptHop/root/input`, `integration.TestScriptHop/tester/input`, `integration.TestScriptHop/root/questions`, `integration.TestScriptHop/tester/questions`, `integration.TestScriptHop/root/background`, `integration.TestScriptHop/tester/background` | pass |

### PPP

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| HOP-64 | `ppp`: an additional PPPoE connection ([F62](#findings)) | `pallium/hops/ppp.py:2` | `pallium/hops/ppp.py` | `internal/tunnel` | `integration.TestPPP/egress`, `integration.TestPPP/dns`, `integration.TestPPP/second_hop`, `integration.TestPPP/existing_connection`, `integration.TestPPP/interruption`, `integration.TestPPP/removal`, `integration.TestPPP/cleanup` | pass |
| HOP-65 | `provider` (default `provider`): file in `/etc/ppp/peers` | `pallium/hops/ppp.py:38` | `pallium/hops/ppp.py` | `internal/hops`, `internal/tunnel` | `TestParsePPPOptions`, `TestAdaptPPPOptions`, `integration.TestPPP/provider` | pass |
| HOP-66 | `device` (default: the device in the provider file) | `pallium/hops/ppp.py:50` | `pallium/hops/ppp.py` | `internal/tunnel` | `TestPPPDevice`, `integration.TestPPP/provider`, `integration.TestPPP/errors` | pass |
| HOP-67 | The hop requires root and must be the first one | `pallium/hops/ppp.py:21` | `pallium/hops/ppp.py` | `internal/session` | `TestCheckSupport`, `integration.TestPPP/errors` | pass |

### OpenConnect

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| HOP-68 | `openconnect` as a native hop ([F29](#findings)) | `pallium/hops/openconnect.py:5` | `pallium/hops/openconnect.py` | `internal/hops` | `TestParseHop/openconnect`, `integration.TestMistakes` | pass |

## Sandbox behavior

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| SBX-01 | The file system is restricted if `virtuser` or `paths` is set | `doc/overview.md:94`, `pallium/sandbox.py:593` | `pallium/sandbox.py` | `internal/sandbox`, `internal/config`, `internal/session` | `TestPathRules/defaults`, `TestPrivate`, `TestPrivateDirectories`, `TestCreatePrivateDirectories`, `integration.TestDefaultIsolation`, `integration.TestPaths/without_virtuser`, `integration.TestPaths/home_directory` | pass |
| SBX-02 | File system restrictions work without a virtual user | `README.md:10` | `pallium/sandbox.py` | `internal/sandbox` | `integration.TestPaths/without_virtuser` | pass |
| SBX-03 | A virtual user gets its own mount and PID namespaces and fresh file systems at `/tmp`, `/run` and similar locations ([F39](#findings)) | `doc/overview.md:98`, `pallium/sandbox.py:124` | `pallium/sandbox.py` | `internal/sandbox` | `integration.TestVirtualUser/isolation` | pass |
| SBX-04 | The home of a virtual user is kept at `~/.config/pallium/virtuser/<name>/home` | `doc/overview.md:101` | `pallium/virtuser.py` | `internal/sandbox` | `integration.TestVirtualUser/persistent_home` | pass |
| SBX-05 | A nested user namespace prevents the application from changing the administrative namespaces | `doc/overview.md:111`, `pallium/sandbox.py:803` | `pallium/sandbox.py` | `internal/netns`, `internal/sandbox` | `integration.TestVirtualUser/administrative_namespace` | pass |
| SBX-06 | `/etc/passwd`, `/etc/group` and `/etc/hostname` contain only the virtual user and host name | `doc/examples.md:38`, `pallium/sandbox.py:456` | `pallium/sandbox.py` | `internal/sandbox` | `integration.TestVirtualUser/identity` | pass |
| SBX-07 | The application starts in the home of the virtual user | `doc/examples.md:40`, `pallium/sandbox.py:521` | `pallium/sandbox.py` | `internal/sandbox` | `integration.TestVirtualUser/working_directory` | pass |
| SBX-08 | Blacklisted paths are covered by files and directories without permissions | `pallium/sandbox.py:264` | `pallium/sandbox.py` | `internal/netns`, `internal/sandbox` | `TestPathRules`, `TestChangedLinks`, `TestRandomRules`, `integration.TestPaths/blacklist`, `integration.TestRootMount/denied` | pass |
| SBX-09 | Missing mount points are created. If this is not permitted in a directory, a new one with the same content takes its place, where the Python version failed | `pallium/sandbox.py:181` | `pallium/sandbox.py` | `internal/netns` | `integration.TestPaths/missing_target`, `integration.TestMounts/substitute` | pass |
| SBX-10 | Rules for nested paths apply from the root down, and exact paths take precedence over patterns | `pallium/sandbox.py:205` | `pallium/sandbox.py` | `internal/sandbox` | `TestPathRules/precedence`, `integration.TestPaths/whitelist`, `integration.TestPaths/blacklist` | pass |
| SBX-11 | With gVisor, system calls are handled by the gVisor kernel | `README.md:8`, `doc/FAQ.md:3` | `pallium/sandbox.py` | `internal/gvisor`, `internal/netns`, `internal/sandbox` | `integration.TestGVisor/kernel` | pass |
| SBX-12 | With gVisor, `exec` and `shell` join the running container | `pallium/sandbox.py:661` | `pallium/sandbox.py` | `internal/gvisor`, `internal/netns`, `internal/sandbox` | `integration.TestGVisor/exec` | pass |
| SBX-13 | With gVisor, interactive programs can use the terminal | `pallium/sandbox.py:737` | `pallium/sandbox.py` | `internal/netns` | `integration.TestGVisor/terminal` | pass |
| SBX-14 | With gVisor, a command given as a string runs through a shell ([F40](#findings)) | `pallium/sandbox.py:696` | `pallium/sandbox.py` | `internal/session` | `integration.TestGVisorSandbox/shell_command` | pass |
| SBX-15 | With gVisor, programs have the ID of the user in a user namespace of their own, and control the terminal. These are the options `--uid-map`, `--gid-map` and `--controlling-terminal` of `gvisor-init` ([F42](#findings)) | `pallium/gvisor-init/main.c:67` | `pallium/gvisor-init/main.c` | `internal/netns` | `integration.TestGVisor/identity`, `integration.TestGVisor/terminal` | pass |
| SBX-16 | `gvisor-init` options `--mount-root`, `--exec-file` and `--rm` ([F42](#findings)) | `pallium/gvisor-init/main.c:64` | `pallium/gvisor-init/main.c` | – | – | dropped |
| SBX-17 | With `gui`, applications use a nested X11 server and cannot reach the one of the host | `README.md:263`, `pallium/xpra.py:33` | `pallium/xpra.py`, `pallium/xlib.py` | `internal/gui` | `integration.TestGUI/host_socket` | pass |
| SBX-18 | X11 access for programs that run as another user ([F35](#findings)) | `README.md:261`, `pallium/graphics.py:96` | `pallium/graphics.py`, `pallium/xlib.py` | `internal/gui` | `integration.TestGUI/other_user`, `integration.TestGUI/access_list` | pass |
| SBX-19 | A Unix socket proxy relays audio to the PulseAudio daemon of the calling user ([F34](#findings)) | `README.md:266`, `pallium/audio.py:119` | `pallium/audio.py` | `internal/audio`, `internal/netns` | `TestCover`, `integration.TestAudio/proxy` | pass |
| SBX-20 | As root, the application can run as another real user, which the property `user` selects ([F36](#findings)) | `README.md:287`, `pallium/profiles.py:113` | `pallium/profiles.py`, `pallium/sandbox.py` | `internal/sandbox` | `integration.TestRealUser` | pass |
| SBX-21 | With gVisor, a program in any other namespace than the last one, which `--namespace` selects, runs without gVisor | `README.md:225`, `pallium/sandbox.py:635` | `pallium/sandbox.py` | `internal/netns`, `internal/session` | `integration.TestGVisorSandbox/namespace` | pass |
| SBX-22 | Without `gui`, programs that see the files of the host can use the X11 server of the user, also if it requires a cookie ([F70](#findings)) | `doc/examples.md:130` | `pallium/sandbox.py` | `internal/gui` | `integration.TestGUI/default`, `integration.TestGUI/home` | pass |

SBX-16 is not necessary: the Python version never uses these options, and in Go, pallium itself takes the place of
`gvisor-init` ([F42](#findings)).

## Networking behavior

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| NET-01 | Each hop has its own network namespace. A veth pair connects it to the previous one, which masquerades its traffic ([F63](#findings), [F68](#findings)) | `README.md:177`, `pallium/profiles.py:449` | `pallium/profiles.py`, `pallium/netns.py` | `internal/netns`, `internal/network` | `integration.TestNetworkSetup/links`, `integration.TestBridge/hardware_addresses`, `integration.TestChain/root/dummy`, `integration.TestChain/tester/dummy` | pass |
| NET-02 | Links use private networks that the host does not use: /28 for IPv4 and /64 for IPv6 | `pallium/util.py:275` | `pallium/util.py` | `internal/network` | `TestPool`, `integration.TestNetworkSetup/forwarding` | pass |
| NET-03 | IP forwarding is enabled and allowed for the first link ([F46](#findings)) | `pallium/profiles.py:675` | `pallium/profiles.py`, `pallium/sysutil.py` | `internal/network` | `integration.TestNetworkSetup/forwarding` | pass |
| NET-04 | Services of a hop, such as the SOCKS port of Tor, cannot be reached from the host | `pallium/profiles.py:736` | `pallium/profiles.py` | `internal/network` | `integration.TestNetworkSetup/output_filter` | pass |
| NET-05 | No traffic and no DNS query leaves the host outside the chain | `README.md:14` | `pallium/profiles.py` | `internal/session` | `integration.TestLeaks` | pass |
| NET-06 | Each namespace has its own overlay on `/etc`, so that changes to `resolv.conf` do not affect the host | `pallium/filesystem.py:11`, `pallium/netns.py:343` | `pallium/filesystem.py`, `pallium/netns.py` | `internal/netns` | `integration.TestResolvConfOverlay`, `integration.TestEtc` | pass |
| NET-07 | Checksum offloading is disabled for the bridge, because it breaks DHCP. The other links do not need this | `pallium/profiles.py:477` | `pallium/profiles.py` | `internal/network` | `integration.TestBridge/dhcp`, `integration.TestProfileBridge/dhcp` | pass |
| NET-08 | Applications without root can use `ping` | `pallium/sysutil.py:252`, `pallium/profiles.py:1215` | `pallium/sysutil.py`, `pallium/profiles.py` | `internal/netns`, `internal/netstack` | `integration.TestUnprivileged/ping`, `integration.TestSlirp/ping` | pass |
| NET-09 | IPv6 is offered only if the host has a default route for it | `pallium/runtime.py:26`, `pallium/util.py:259` | `pallium/runtime.py`, `pallium/util.py` | `internal/network`, `internal/session` | `integration.TestHasDefaultRoute`, `integration.TestSlirp/without_ipv6` | pass |
| NET-10 | A namespace gets only those routes that the previous hop provides | `pallium/hops/hop.py:365`, `pallium/util.py:127` | `pallium/hops/hop.py`, `pallium/util.py` | `internal/netaddr`, `internal/session` | `TestIntersectNetworks`, `TestRoutes`, `integration.TestWireGuard/root/split`, `integration.TestWireGuard/tester/split` | pass |
| NET-11 | IPv6 addresses are usable immediately, without duplicate address detection | `pallium/profiles.py:985`, `pallium/sysutil.py:273` | `pallium/profiles.py`, `pallium/sysutil.py` | `internal/network` | `integration.TestNetworkSetup/ipv6_addresses` | pass |
| NET-12 | nftables rules are managed over netlink, without the `nft` program ([F58](#findings)) | `pallium/nftables.py:27` | `pallium/nftables.py`, `pallium/nft/constants.py`, `pallium/nft/datatypes.py` | `internal/nft` | `integration.TestNftRules` | pass |
| NET-13 | Without root, slirpnetstack is preferred over slirp4netns. In Go, this is the case with `"slirp_backend": "external"`. By default, a network stack that is part of pallium replaces both | `README.md:86`, `pallium/slirp.py:34` | `pallium/slirp.py` | `internal/slirp`, `internal/netstack` | `TestSelectBackend`, `TestInsideResetAfterEnd`, `integration.TestSlirp/embedded` | pass |
| NET-14 | slirpnetstack as the backend ([F47](#findings)) | `pallium/slirp.py:80` | `pallium/slirp.py` | `internal/slirp` | `TestStartTool`, `integration.TestSlirp/slirpnetstack` | pass |
| NET-15 | slirp4netns as the backend | `pallium/slirp.py:47` | `pallium/slirp.py` | `internal/slirp` | `TestStartTool`, `integration.TestSlirp/slirp4netns` | pass |
| NET-16 | Applications cannot reach services on the loopback interface of the host | `pallium/slirp.py:63` | `pallium/slirp.py` | `internal/netstack`, `internal/slirp`, `internal/network` | `integration.TestHostLoopback` | pass |
| NET-17 | A separate routing table sends the traffic of the next namespace into the tunnel of a proxy hop | `pallium/hops/socks.py:52`, `pallium/hops/hop.py:18` | `pallium/hops/socks.py`, `pallium/hops/hop.py` | `internal/network`, `internal/tunnel` | `integration.TestSOCKS/root/policy_routing`, `integration.TestSOCKS/tester/policy_routing` | pass |
| NET-18 | The first namespace uses the DNS servers of the host. In Go, this works without root even if they only answer the host itself | `pallium/profiles.py:1270` | `pallium/profiles.py` | `internal/session`, `internal/netstack`, `internal/slirp` | `integration.TestSlirp/local_dns` | pass |
| NET-19 | A session ends together with its command. In Go, everything that the programs have sent before still arrives | `pallium/profiles.py:1277` | `pallium/profiles.py`, `pallium/slirp.py` | `internal/session`, `internal/network`, `internal/netstack`, `internal/slirp`, `internal/netns` | `TestDelayedStart`, `TestManyDelayedStarts`, `integration.TestSessionEnd` | pass |

## Bridge behavior

The properties are listed under [Configuration properties](#configuration-properties). Tests that route the traffic of
the whole system run in a virtual machine and under the reboot timer of step 2.

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| BRG-01 | A bridge requires root | `doc/overview.md:128` | `pallium/profiles.py` | `internal/network` | `integration.TestBridge/requires_root`, `integration.TestProfileBridge/requires_root` | pass |
| BRG-02 | Route the traffic of the whole system through a chain with `0.0.0.0/0` and `::/0` ([F65](#findings)) | `doc/overview.md:129`, `doc/overview.md:137` | `pallium/profiles.py` | `internal/network`, `internal/session` | `TestBypass`, `integration.TestBridge/route_all_ipv4`, `integration.TestBridge/route_all_ipv6`, `integration.TestProfileBridge/reserved_bypass`, `integration.TestSystemRouting` | pass |
| BRG-03 | Local traffic is marked and uses a second routing table, while forwarded traffic keeps using the default one ([F66](#findings), [F67](#findings), [F69](#findings)) | `doc/overview.md:139` | `pallium/profiles.py`, `pallium/util.py` | `internal/network`, `internal/nft` | `TestBridgeTable`, `TestClassify`, `TestHasListener`, `TestListConnections`, `TestLeadsTo`, `integration.TestBridge/policy_routing`, `integration.TestBridge/reverse_path` | pass |
| BRG-04 | A virtual machine on the bridge gets an address over DHCP and uses the chain | `doc/overview.md:136`, `doc/examples.md:152` | `pallium/dhcp.py`, `pallium/profiles.py` | `internal/dhcp`, `internal/network` | `TestExchange`, `TestRouter`, `integration.TestDHCP`, `integration.TestBridge/dhcp`, `integration.TestProfileBridge/dhcp`, `integration.TestVMBehindTor` | pass |
| BRG-05 | The DHCP server announces the DNS servers of the chain ([F60](#findings)) | `pallium/profiles.py:1020`, `pallium/dhcp.py:53` | `pallium/dhcp.py`, `pallium/profiles.py`, `pallium/resolvconf.py` | `internal/dhcp`, `internal/dns` | `TestRelay`, `integration.TestDHCP/clients`, `integration.TestBridge/dhcp_dns`, `integration.TestProfileBridge/dhcp` | pass |
| BRG-06 | A bridge name that is in use and a missing `eth_bridge` device cause clear errors | `pallium/profiles.py:457`, `pallium/profiles.py:1132` | `pallium/profiles.py`, `pallium/exceptions.py` | `internal/network` | `integration.TestBridge/errors`, `integration.TestProfileBridge/errors` | pass |
| BRG-07 | Ending the session removes the bridge and its routes and rules ([F46](#findings)) | `pallium/profiles.py:1065` | `pallium/profiles.py` | `internal/network` | `integration.TestBridge/restore`, `integration.TestBridge/second_bridge`, `integration.TestProfileBridge/restore` | pass |

## Documented examples and extras

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| EXM-01 | Hardened browser with gVisor, GUI, audio, a virtual user and a shared folder | `README.md:105`, `doc/examples.md:86` | `pallium/sandbox.py`, `pallium/xpra.py`, `pallium/virtuser.py` | `internal/sandbox` | `integration.TestHardenedBrowser/persistent` | pass |
| EXM-02 | Hardened browser with `$tmp` | `doc/examples.md:109` | `pallium/sandbox.py`, `pallium/xpra.py`, `pallium/virtuser.py` | `internal/sandbox` | `integration.TestHardenedBrowser/temporary` | pass |
| EXM-03 | Chain of SOCKS, Tor and OpenVPN over TCP, with a virtual user, GUI and audio | `README.md:128`, `README.md:147` | `pallium/profiles.py`, `pallium/hops/socks.py`, `pallium/hops/tor.py`, `pallium/hops/openvpn.py` | `internal/hops` | `integration.TestNetworkChaining` | pass |
| EXM-04 | Demo: `run` and then `shell` in the same Tor session | `README.md:247` | `pallium/cmd.py`, `pallium/hops/tor.py` | `internal/session` | `integration.TestTorExamples/demo/root`, `integration.TestTorExamples/demo/tester` | pass |
| EXM-05 | Virtual user `johndoe` with a shared folder at `/mnt` ([F01](#findings)) | `doc/examples.md:4` | `pallium/sandbox.py`, `pallium/virtuser.py` | `internal/sandbox` | `integration.TestExamples/virtual_user/root`, `integration.TestExamples/virtual_user/tester` | pass |
| EXM-06 | Capture the traffic of one program with `extra/scripts/wireshark` and the empty profile | `doc/examples.md:47`, `extra/scripts/wireshark:3` | `extra/scripts/wireshark` | `internal/session` | `integration.TestExamples/wireshark` | substituted |
| EXM-07 | Zoom with GUI, audio and whitelisted paths | `doc/examples.md:63` | `pallium/sandbox.py`, `pallium/xpra.py`, `pallium/audio.py` | `internal/sandbox` | `integration.TestZoom` | substituted |
| EXM-08 | BitTorrent client behind OpenVPN, using the X11 socket of the host | `doc/examples.md:112` | `pallium/hops/openvpn.py` | `internal/hops` | `integration.TestBitTorrent` | pass |
| EXM-09 | Virtual machine behind Tor, connected to the bridge `torbr` | `doc/examples.md:133` | `pallium/profiles.py`, `pallium/dhcp.py`, `pallium/hops/tor.py` | `internal/session` | `integration.TestVMBehindTor` | substituted |
| EXM-10 | Installed Tor profile with the top-level `chain` | `extra/profiles/tor.json:2` | `extra/profiles/tor.json` | `internal/hops` | `integration.TestTorExamples/command_line/root`, `integration.TestTorExamples/command_line/tester` | pass |
| EXM-11 | OpenConnect through the script hop, the documented way to use it | `README.md:26`, `extra/scripts/openconnect:4` | `extra/scripts/openconnect`, `pallium/hops/script.py` | `internal/tunnel` | `integration.TestExamples/openconnect/root`, `integration.TestExamples/openconnect/tester` | pass |
| EXM-12 | PPP with a temporary browser profile | `pallium/hops/ppp.py:10` | `pallium/hops/ppp.py` | `internal/hops` | `integration.TestPPPBrowser` | pass |
| EXM-13 | Use of pallium as a library ([F49](#findings)) | `README.md:100`, `examples/tor.py:26` | `examples/tor.py` | `pkg/pallium` | `integration.TestTorExamples/go_program/root`, `integration.TestTorExamples/go_program/tester`, `integration.TestAPI` | pass |
| EXM-14 | A browser of a virtual user does not reuse the browser that already runs on the host | `README.md:283` | `pallium/sandbox.py`, `pallium/virtuser.py` | `internal/sandbox` | `integration.TestSeparateBrowser` | pass |
| EXM-15 | `firefox_wrapper.py` starts Firefox with preset `about:config` settings ([F71](#findings)) | `extra/tor-browser/firefox_wrapper.py:4` | `extra/tor-browser/firefox_wrapper.py` | `extra/tor-browser/firefox_wrapper` | `integration.TestFirefoxWrapper` | pass |
| EXM-16 | `firefox_wrapper.py` starts the Tor Browser without Tor | `extra/tor-browser/firefox_wrapper.py:6` | `extra/tor-browser/firefox_wrapper.py` | `extra/tor-browser/firefox_wrapper` | `integration.TestFirefoxWrapper/tor_browser` | substituted |
| EXM-17 | `firefox_wrapper.py -s`, `--setting <name> <value>` | `extra/tor-browser/firefox_wrapper.py:49` | `extra/tor-browser/firefox_wrapper.py` | `extra/tor-browser/firefox_wrapper` | `integration.TestFirefoxWrapper/setting` | pass |
| EXM-18 | `firefox_wrapper.py -d`, `--install-dir <directory>` (default `/usr/lib/firefox`) | `extra/tor-browser/firefox_wrapper.py:50` | `extra/tor-browser/firefox_wrapper.py` | `extra/tor-browser/firefox_wrapper` | `integration.TestFirefoxWrapper/install_dir` | pass |
| EXM-19 | `firefox_wrapper.py <command>` (default `firefox`) | `extra/tor-browser/firefox_wrapper.py:51` | `extra/tor-browser/firefox_wrapper.py` | `extra/tor-browser/firefox_wrapper` | `integration.TestFirefoxWrapper/command` | pass |

- **EXM-06:** Wireshark needs a graphical desktop, so a script takes its place. It copies the packets, which the test
  then examines. `dumpcap`, the part of Wireshark that records them, is the real one.
- **EXM-07:** The real client runs with the documented profile, up to the page for the login. Everything after that
  needs the servers of Zoom. The test therefore uses the camera and the loudspeaker with other programs in the same
  session. A device that only delivers zeros stands for the camera, because the virtual machine has none.
- **EXM-09:** A set of namespaces stands for the virtual machine, so no virtualization software takes part in the test.
  It is connected with the bridge through a `macvlan` interface, like a "bridged adapter", and gets its address and its
  DNS server from the DHCP server of pallium with a real DHCP client.
- **EXM-12:** A PPP connection needs root, but Chromium does not run as root. The example is therefore in
  [`doc/examples.md`](examples.md#browser-with-another-ip-address) now and has the property `user`, which the Python
  version does not have ([F36](#findings)).
- **EXM-16:** The Tor Browser is not in the disk image of the tests. Firefox takes its place, with the same settings for
  Tor in its profile, and a script takes the place of `torbrowser-launcher`. The wrapper has also been tried by hand
  with version 16.0.4 of the real browser, whose script `start-tor-browser` it started: only with the wrapper, the
  browser loaded a page from a local server without Tor.

## Programming interface

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| API-01 | Start a session, and end it when the program leaves its context. In Go, the method `Stop` ends it | `examples/tor.py:27`, `pallium/profiles.py:324` | `pallium/profiles.py` | `pkg/pallium` | `integration.TestAPI/session` | pass |
| API-02 | Run code in a session and get its result. In Go, this is a command, which can also be the current program itself | `examples/tor.py:21`, `pallium/profiles.py:424` | `pallium/profiles.py`, `pallium/netns.py` | `pkg/pallium` | `integration.TestAPI/run` | pass |
| API-03 | Errors in a session reach the caller | `tests/test_api.py:321`, `pallium/netns.py:218` | `pallium/profiles.py`, `pallium/netns.py` | `pkg/pallium` | `integration.TestAPI/error` | pass |
| API-04 | Enter the namespaces in the calling process, as root ([F48](#findings), [F49](#findings)) | `examples/tor.py:34`, `pallium/netns.py:292` | `pallium/netns.py`, `pallium/profiles.py` | – | – | dropped |
| API-05 | Create a profile from a file or from a JSON object | `pallium/profiles.py:165`, `pallium/profiles.py:243` | `pallium/profiles.py` | `pkg/pallium` | `TestLoadProfile`, `integration.TestAPI` | pass |
| API-06 | Create a profile in code | `tests/test_api.py:74` | `pallium/config.py`, `pallium/profiles.py` | `pkg/pallium` | `TestNewProfile`, `integration.TestAPI/session` | pass |
| API-07 | List all profiles | `pallium/profiles.py:53` | `pallium/profiles.py` | `pkg/pallium` | `TestListProfiles`, `integration.TestAPI/running` | pass |
| API-08 | List only running profiles ([F23](#findings)) | `pallium/profiles.py:58` | `pallium/profiles.py` | `pkg/pallium` | `TestListProfiles/running`, `integration.TestAPI/running` | pass |
| API-09 | Set defaults for `quiet` and `debug` for all profiles. In Go, they are options of each start | `pallium/profiles.py:78` | `pallium/profiles.py` | `pkg/pallium` | `integration.TestAPI/options` | pass |

API-04 is not possible in Go: a process has several threads from the start, and the kernel does not let such a process
enter other user or mount namespaces ([F48](#findings)). In place of this, a program can start itself in the session
with the command `/proc/self/exe`.

## Python tests

Each test in `tests/` with its Go equivalent.

Before their removal, the tests in `tests/test_api.py` also ran in the [service lab](../test/README.md#the-service-lab)
instead of using servers on the internet ([F51](#findings)). They showed how the Python version behaves there: all of
them passed except `test_bridge_dhcp` ([F60](#findings)). This required pyroute2 0.7.12 ([F58](#findings)) and a wrapper
for tun2socks, which passes the options `-device` and `-proxy` on with two dashes ([F59](#findings)).

### `tests/test_api.py`, class `TestPythonInterface`

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| PYT-01 | `test_pyroute` | `tests/test_api.py:160` | `pallium/nftables.py` | `internal/nft` | `integration.TestNftRules/table_lifecycle` | pass |
| PYT-02 | `test_no_chain_no_dns` | `tests/test_api.py:178` | `pallium/profiles.py` | `internal/session` | `integration.TestNoChain/root/without_dns`, `integration.TestNoChain/tester/without_dns` | pass |
| PYT-03 | `test_no_chain` | `tests/test_api.py:187` | `pallium/profiles.py` | `internal/session` | `integration.TestNoChain/root/with_dns`, `integration.TestNoChain/tester/with_dns` | pass |
| PYT-04 | `test_tor_simple` | `tests/test_api.py:203` | `pallium/hops/tor.py` | `internal/tunnel` | `integration.TestTor/root/exit_address`, `integration.TestTor/tester/exit_address` | pass |
| PYT-05 | `test_tor_onion_url` | `tests/test_api.py:220` | `pallium/hops/tor.py` | `internal/tunnel` | `integration.TestTor/root/onion_service`, `integration.TestTor/tester/onion_service` | pass |
| PYT-06 | `test_ssh_no_dns` | `tests/test_api.py:272` | `pallium/hops/ssh.py` | `internal/tunnel` | `integration.TestSSH/root/without_dns`, `integration.TestSSH/tester/without_dns` | pass |
| PYT-07 | `test_ssh_dns` | `tests/test_api.py:277` | `pallium/hops/ssh.py`, `pallium/dnsproxy.py` | `internal/tunnel`, `internal/dns` | `integration.TestSSH/root/tcp_dns`, `integration.TestSSH/tester/tcp_dns` | pass |
| PYT-08 | `test_openvpn` | `tests/test_api.py:282` | `pallium/hops/openvpn.py` | `internal/tunnel` | `integration.TestOpenVPN/root/tcp`, `integration.TestOpenVPN/tester/tcp` | pass |
| PYT-09 | `test_openvpn_ipv6` | `tests/test_api.py:288` | `pallium/hops/openvpn.py` | `internal/tunnel` | `integration.TestOpenVPN/root/udp`, `integration.TestOpenVPN/tester/udp` | pass |
| PYT-10 | `test_tor_openvpn_ipv4` | `tests/test_api.py:295` | `pallium/hops/tor.py`, `pallium/hops/openvpn.py` | `internal/tunnel` | `integration.TestTor/root/chain/before_OpenVPN`, `integration.TestTor/tester/chain/before_OpenVPN` | pass |
| PYT-11 | `test_socks5_dns_udp` | `tests/test_api.py:302` | `pallium/hops/socks.py` | `internal/tunnel`, `internal/netstack` | `integration.TestSOCKS/root/udp_dns`, `integration.TestSOCKS/tester/udp_dns` | pass |
| PYT-12 | `test_http_no_dns` | `tests/test_api.py:310` | `pallium/hops/socks.py` | `internal/tunnel`, `internal/netstack` | `integration.TestHTTPProxy/root/egress`, `integration.TestHTTPProxy/tester/egress` | pass |
| PYT-13 | `test_exception` | `tests/test_api.py:321` | `pallium/netns.py`, `pallium/profiles.py` | `pkg/pallium` | `integration.TestAPI/error` | pass |
| PYT-14 | `test_openvpn_custom_dns_resolv_conf` | `tests/test_api.py:333` | `pallium/hops/openvpn.py` | `internal/tunnel`, `internal/session` | `integration.TestOpenVPN/root/custom_dns`, `integration.TestOpenVPN/tester/custom_dns` | pass |
| PYT-15 | `test_bridge_ipv4` | `tests/test_api.py:343` | `pallium/profiles.py` | `internal/session`, `internal/network` | `integration.TestSystemRouting/ipv4`, `integration.TestBridge/route_all_ipv4` | pass |
| PYT-16 | `test_bridge_ipv6` | `tests/test_api.py:352` | `pallium/profiles.py` | `internal/session`, `internal/network` | `integration.TestSystemRouting/ipv6`, `integration.TestBridge/route_all_ipv6` | pass |
| PYT-17 | `test_openvpn_ipv4_route_only` | `tests/test_api.py:361` | `pallium/hops/openvpn.py`, `pallium/profiles.py` | `internal/tunnel`, `internal/session` | `integration.TestOpenVPN/root/ipv4_route_only`, `integration.TestOpenVPN/tester/ipv4_route_only` | pass |
| PYT-18 | `test_bridge_dhcp` | `tests/test_api.py:379` | `pallium/dhcp.py`, `pallium/profiles.py` | `internal/dhcp` | `integration.TestVPNBridge/dhcp`, `integration.TestBridge/dhcp` | pass |
| PYT-19 | `test_bridge_dhcp_dns` | `tests/test_api.py:383` | `pallium/dhcp.py`, `pallium/profiles.py` | `internal/dhcp` | `integration.TestVPNBridge/dhcp_dns`, `integration.TestBridge/dhcp_dns` | pass |
| PYT-20 | `test_bridge_eth`, which is commented out | `tests/test_api.py:386` | `pallium/profiles.py` | `internal/session`, `internal/network` | `integration.TestVPNBridge/eth_bridge`, `integration.TestBridge/eth_bridge` | pass |
| PYT-21 | `test_openvpn_kill_switch` | `tests/test_api.py:461` | `pallium/profiles.py`, `pallium/hops/openvpn.py` | `internal/tunnel`, `internal/nft` | `integration.TestOpenVPN/root/kill_switch`, `integration.TestOpenVPN/tester/kill_switch` | pass |

### `tests/test_cli.py`

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| PYT-22 | `test_virtuser` | `tests/test_cli.py:104` | `pallium/virtuser.py`, `pallium/sandbox.py` | `internal/sandbox` | `integration.TestVirtualUser/identity` | pass |
| PYT-23 | `test_mv` | `tests/test_cli.py:115` | `pallium/cmd.py` | `internal/cli`, `internal/transfer` | `integration.TestVirtualUser/transfer`, `integration.TestMove/to_sandbox`, `integration.TestMove/from_sandbox`, `integration.TestCopy/recursive` | pass |
| PYT-24 | `test_port_forwarding` | `tests/test_cli.py:156` | `pallium/slirp.py`, `pallium/profiles.py` | `internal/forward` | `integration.TestPortForwarding/tcp` | pass |

### `tests/test_config.py` ([F50](#findings))

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| PYT-25 | `test_json_serializable` | `tests/test_config.py:11` | `pallium/config.py` | `internal/config` | `TestParseProfile/types`, `integration.TestRun/command` | pass |
| PYT-26 | `test_sandbox_config` | `tests/test_config.py:23` | `pallium/config.py`, `pallium/sandbox.py` | `internal/config` | `TestParseSandbox/gui_and_temporary_user`, `integration.TestGUI/xpra` | pass |
| PYT-27 | `test_config` | `tests/test_config.py:33` | `pallium/config.py` | `internal/config` | `TestParseNetwork/socks`, `integration.TestSOCKS/root/egress`, `integration.TestSOCKS/tester/egress` | pass |

### `tests/test_sandbox.py`

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| PYT-28 | `test_gvisor` | `tests/test_sandbox.py:28` | `pallium/sandbox.py` | `internal/gvisor`, `internal/netns`, `internal/sandbox` | `integration.TestGVisorSandbox/only_gvisor` | pass |
| PYT-29 | `test_virtuser` | `tests/test_sandbox.py:43` | `pallium/sandbox.py`, `pallium/virtuser.py` | `internal/sandbox` | `integration.TestVirtualUser/identity` | pass |
| PYT-30 | `test_minimal_filesystem` | `tests/test_sandbox.py:56` | `pallium/sandbox.py` | `internal/sandbox` | `integration.TestPaths/base_mode` | pass |
| PYT-31 | `test_blacklist` | `tests/test_sandbox.py:75` | `pallium/sandbox.py` | `internal/sandbox` | `integration.TestPaths/blacklist` | pass |
| PYT-32 | `test_mount` | `tests/test_sandbox.py:95` | `pallium/sandbox.py` | `internal/sandbox` | `integration.TestPaths/bind`, `integration.TestPaths/missing_target` | pass |

### `tests/test_unprivileged.py`

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| PYT-33 | `test_gui` | `tests/test_unprivileged.py:17` | `pallium/xpra.py`, `pallium/xlib.py` | `internal/gui` | `integration.TestGUI/browser` | pass |

### `tests/test_distributions.py`, class `TestInstallScript`

[Virtual machines with the images of the distributions](../test/README.md#other-distributions) replace the Vagrant
boxes.

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| PYT-34 | `TestInstallScript.test_fedora_latest` | `tests/test_distributions.py:39` | `install.sh` | – | `integration.TestInstallation` on Fedora 45 | pass |
| PYT-35 | `TestInstallScript.test_archlinux` | `tests/test_distributions.py:42` | `install.sh` | – | `integration.TestInstallation` on Arch Linux | pass |
| PYT-36 | `TestInstallScript.test_debian_bullseye` | `tests/test_distributions.py:45` | `install.sh` | – | `integration.TestInstallation` on Debian 13 | substituted |
| PYT-37 | `TestInstallScript.test_ubuntu_jammy` | `tests/test_distributions.py:48` | `install.sh` | – | `integration.TestInstallation` on Ubuntu 22.04 | pass |
| PYT-38 | `TestInstallScript.test_centos_stream8` | `tests/test_distributions.py:51` | `install.sh` | – | `integration.TestInstallation` on CentOS Stream 9 | substituted |
| PYT-39 | `TestInstallScript.test_opensuse_leap15` | `tests/test_distributions.py:54` | `install.sh` | – | `integration.TestInstallation` on openSUSE Leap 15.6 | pass |

The package servers of CentOS Stream 8 do not exist any more, and those of Debian 11 are not complete. The tests
therefore use the next versions with all packages, which are CentOS Stream 9 and Debian 13. These tests belong to the
group `installation`, which only runs on demand, because it depends on the servers of others.

### `tests/test_distributions.py`, class `TestPyinstallerBuild`, which inherits all but one test

| ID | Scenario | Source | Python module | Go package | Test | Status |
|---|---|---|---|---|---|---|
| PYT-40 | `TestPyinstallerBuild.test_fedora_latest` | `tests/test_distributions.py:39` | `dist/build.sh` | `cmd/pallium`, `dist` | `integration.TestRelease` on Fedora 45 | pass |
| PYT-41 | `TestPyinstallerBuild.test_archlinux` | `tests/test_distributions.py:42` | `dist/build.sh` | `cmd/pallium`, `dist` | `integration.TestRelease` on Arch Linux | pass |
| PYT-42 | `TestPyinstallerBuild.test_debian_bullseye` | `tests/test_distributions.py:45` | `dist/build.sh` | `cmd/pallium`, `dist` | `integration.TestRelease` on Debian 11 | pass |
| PYT-43 | `TestPyinstallerBuild.test_ubuntu_jammy` | `tests/test_distributions.py:48` | `dist/build.sh` | `cmd/pallium`, `dist` | `integration.TestRelease` on Ubuntu 22.04 | pass |
| PYT-44 | `TestPyinstallerBuild.test_centos_stream8` | `tests/test_distributions.py:71` | `dist/build.sh` | `cmd/pallium`, `dist` | `integration.TestRelease` on CentOS Stream 8 | pass |
| PYT-45 | `TestPyinstallerBuild.test_opensuse_leap15` | `tests/test_distributions.py:54` | `dist/build.sh` | `cmd/pallium`, `dist` | `integration.TestRelease` on openSUSE Leap 15.6 | pass |

## Python files

Where the code of each file went, and in which step.

| Python file | Go package | Step | Note |
|---|---|---|---|
| `pallium/__init__.py` | `pkg/pallium` | T06 |  |
| `pallium/audio.py` | `internal/audio` | T11 | The proxy knows the protocol, and passes on only what is necessary for sound |
| `pallium/cmd.py` | `internal/cli`, `internal/transfer`, `cmd/pallium` | T06 | `internal/transfer` copies and moves files |
| `pallium/config.py` | `internal/config`, `internal/jsonconf` | T03 | `internal/jsonconf` replaces the decorator `json_deserializable` |
| `pallium/debugging.py` | `internal/session`, `internal/capture` | T06, T16 | The recordings of `tcpdump` |
| `pallium/dhcp.py` | `internal/dhcp` | T05, T16 | pallium assigns the addresses itself, without `dnsmasq` |
| `pallium/dnsproxy.py` | `internal/dns` | T08 | The server that asks others over TCP |
| `pallium/exceptions.py` | `internal/config` | T03 | Go errors need no common class. Each package defines its own ones |
| `pallium/filesystem.py` | `internal/netns` | T04 | The overlay on `/etc` |
| `pallium/graphics.py` | `internal/gui` | T11 | Access for programs that run as another user |
| `pallium/gvisor-init/main.c` | `internal/netns` | T10 | pallium itself runs on gVisor in place of this program |
| `pallium/gvisor-init/Makefile` | – | T10 | Only for the C program |
| `pallium/gvisor-init/nolibc/` | – | T10 | Only for the C program |
| `pallium/hops/__init__.py` | `internal/hops` | T03 | Registry of the hop types |
| `pallium/hops/dummy.py` | `internal/hops`, `internal/session` | T06 | The session adds the last hop |
| `pallium/hops/hop.py` | `internal/hops`, `internal/session`, `internal/tunnel` | T03, T08 | Parsing first, then DNS and routes |
| `pallium/hops/openconnect.py` | `internal/hops` | T03 | Replaced by an error that points to the type `script` |
| `pallium/hops/openvpn.py` | `internal/hops`, `internal/tunnel` | T09 | Including questions in the terminal, for example for a password |
| `pallium/hops/ppp.py` | `internal/hops`, `internal/tunnel`, `internal/network` | T09 | Waits until the connection is established, and notices when `pppd` ends |
| `pallium/hops/script.py` | `internal/hops`, `internal/tunnel` | T09 | Waits until the network interface is ready, and accepts numbers as properties |
| `pallium/hops/socks.py` | `internal/hops`, `internal/tunnel`, `internal/proxy`, `internal/netstack` | T08 | pallium contains the client for proxies. `tun2socks` is optional |
| `pallium/hops/socksapp.py` | `internal/tunnel` | T08 | What the SSH hop and the Tor hop have in common |
| `pallium/hops/ssh.py` | `internal/hops`, `internal/tunnel`, `internal/supervisor`, `internal/terminal` | T08 | Including questions in the terminal, for example for a password |
| `pallium/hops/tor.py` | `internal/hops`, `internal/tunnel`, `internal/session`, `internal/dns` | T08 | Including the DNS server for the programs |
| `pallium/hops/wireguard.py` | `internal/hops`, `internal/tunnel`, `internal/wireguard`, `internal/network` | T09 | Accepts all files for `wg-quick` |
| `pallium/netns.py` | `internal/netns`, `internal/reexec`, `internal/ipc`, `internal/supervisor` | T04 | A Go process cannot enter other namespaces. [`architecture.md`](architecture.md) describes the replacement |
| `pallium/nft/__init__.py` | – | T05 | Empty |
| `pallium/nft/constants.py` | – | T05 | Replaced by `github.com/google/nftables` |
| `pallium/nft/datatypes.py` | – | T05 | Replaced by `github.com/google/nftables` |
| `pallium/nftables.py` | `internal/nft` | T05 |  |
| `pallium/onexit.py` | `internal/sysutil` | T04 | Functions for the cleanup belong to a session, not to the process |
| `pallium/profiles.py` | `internal/session`, `internal/config`, `internal/network`, `internal/nft` | T03, T05, T06 | Profile loading, network setup, session lifecycle |
| `pallium/resolvconf.py` | `internal/dns` | T04 |  |
| `pallium/runtime.py` | `internal/config`, `internal/network` | T03, T07 | Directories first, then the detection of IPv6 |
| `pallium/sandbox.py` | `internal/sandbox`, `internal/netns`, `internal/gvisor`, `internal/config` | T03, T10 | Parsing first, then the sandbox itself |
| `pallium/security.py` | `internal/security` | T03 |  |
| `pallium/slirp.py` | `internal/slirp`, `internal/forward` | T07 | By default, `internal/netstack` replaces the external programs |
| `pallium/sysutil.py` | `internal/sysutil`, `internal/netns`, `internal/ipc`, `internal/network` | T04, T05 | The standard library and `golang.org/x/sys/unix` replace the calls of the C library |
| `pallium/tor.py` | `internal/tunnel` | T08 | Client for the control protocol of Tor |
| `pallium/typeinfo.py` | – | T03 | Replaced by the types of `net/netip` |
| `pallium/util.py` | `internal/sysutil`, `internal/network`, `internal/netaddr`, `internal/config` | T03, T04, T05 | Processes, address pools, parsing of addresses, `global.json` |
| `pallium/virtuser.py` | `internal/sandbox` | T10 |  |
| `pallium/xlib.py` | `internal/gui` | T11 | The protocol of X11 and the files with cookies, without C libraries |
| `pallium/xpra.py` | `internal/gui` | T11 | The nested X11 server starts together with the session |
| `tests/provision.py` | `test/services`, `test/vm` | T02, T12 | Removed. Local servers replace those at DigitalOcean, and the virtual machines of the harness replace the Vagrant boxes |
| `tests/templates/` | `test/services` | T12 | Removed. The configurations of the servers are part of the code that starts them |
| `dist/` | `dist` | T14 | Replaced by a static Go build |
| `setup.py` | – | T14 | Removed. `go build` and `install.sh` replace it |
| `examples/tor.py` | `pkg/pallium` | T13 | Replaced by the Go program `examples/tor` |

`extra/` is not listed, because its files remain, except for `firefox_wrapper.py`, which is a Go program now. Rows above
cover them.

## Findings

Differences between the Python version and its documentation, and defects that the port does not copy. "run" means
that the behavior was observed by running the unmodified Python code, and "code" that the finding follows from reading
the source. For F01 to F57, except F26, the code ran without namespaces (Python 3.14, pyroute2 0.9.8), so only the code
up to that point was run. F26, F58 and the following ones come from complete sessions in the
[service lab](../test/README.md#the-service-lab) with Python 3.12, including the tests in `tests/test_api.py`. The other
Python tests that need namespaces have not been run.

| ID | Finding | Evidence | Plan for Go |
|---|---|---|---|
| F01 | `sandbox.files`, the spelling used in `doc/examples.md` and `doc/overview.md`, is silently ignored. Only `sandbox.paths` works, so the documented `john` profile runs without its bind mount. | run | Accept both spellings and correct the documentation. |
| F02 | A `bridge` property at the top level of a profile, as `doc/overview.md` suggests, is silently ignored. Only `network.bridge` works. | run | Report an error that names `network.bridge`, and correct the documentation. |
| F03 | Unknown properties are silently ignored, except inside `bridge`, where they cause a traceback. | run | Report an error. Otherwise, a misspelled property would result in less protection than the user expects. |
| F04 | A value of the wrong type is rejected in `network`, `run` and `paths`, but accepted in `bridge` and in most properties of hops and of `sandbox`. For example, `"unpriv_user_ns": "false"` still allows user namespaces, and `"gvisor": {}` runs without gVisor. | run | Check the type of every property. |
| F05 | An unknown hop type ends in `TypeError: exceptions must derive from BaseException`, a missing one in `KeyError`. | run | Report the wrong type and list the supported ones. |
| F06 | `tun2socks` and `socksapp`, two internal base classes, are accepted as hop types. | run | Do not register them. |
| F07 | A hop with the property `providing_routes` fails with an `AttributeError`. | run | Treat it like any other unknown property. |
| F08 | Parsing a profile has side effects: `gui: true` starts Xpra, and `virtuser` writes temporary files. As a result, `list`, `stop` and `exec` into a running session start Xpra as well. | run | Parse without side effects and start helpers together with the session. |
| F09 | Server addresses of the form `[<IPv6 address>]:<port>` are always rejected. An IPv6 address without a port is accepted, but the resulting proxy URL lacks the brackets. Host names are rejected with a traceback. | run | Support IPv6 addresses. Keep rejecting host names, with a clear error. |
| F10 | Port forwardings do not support IPv6, accept port numbers such as 99999 and answer host names with a traceback. | run | Validate addresses and port numbers. |
| F11 | `"command": null` passes validation, but `run` then fails with a traceback. | run | Reject it, or treat it like a missing command. |
| F12 | Malformed JSON, a missing profile and invalid values, such as a wrong route or user name, end in a traceback instead of a readable error. One invalid profile also makes `list` fail. | run | Report readable errors. `list` shows the remaining profiles. |
| F13 | A profile path below `/run/pallium/` is not loaded: the path itself is used in place of the profile, which then fails. | run | Drop the special case. |
| F14 | If `HOME` is not set, pallium fails with a `KeyError` before it parses its arguments. | run | Fall back to the home directory in the password database. |
| F15 | `run` and `exec` return 0 even if the command failed. They return 1 only if the command could not be started. | run | Return the exit status of the command. |
| F16 | If `run.command` of a profile is a string, `exec` drops the arguments of its own command: `pallium exec p echo a b` prints an empty line. | run | Pass all arguments. |
| F17 | `--quiet` silences the slirp helper but not the hops. The undocumented `run.quiet` silences both. | run | Make both equivalent. |
| F18 | `licenses` prints nothing unless pallium was built as a bundle, and `debug` prints nothing without `--pyshell`. | run | Embed the license texts. Print diagnostic information. |
| F19 | The Bash completion offers only `run`, `exec` and `shell`, and looks for profiles in `~/.pallium/profiles`, which is not the profile directory. | code | Complete all commands, options and profile names. |
| F20 | A relative path inside a sandbox, as in `pallium cp --from p a.txt .`, is joined without a separator and therefore never found. | run | Resolve it relative to the root directory of the sandbox. |
| F21 | `cp` does not preserve the permissions of a single file, while `cp -r` does. | code | Preserve them in both cases. |
| F22 | If pallium is killed with `SIGKILL`, its session directory remains and the profile counts as running until somebody deletes the directory. | run | Detect and remove dead sessions. |
| F23 | `Profile.is_running` is not implemented, so `ProfileManager.list(running_only=True)` fails. | code | Implement it. |
| F24 | WireGuard works only as the first hop, as root and without slirp. In every other case the hop fails with an `AttributeError`, because it registers its endpoint as an address instead of a network. This includes all unprivileged sessions. | run | Support every position. |
| F25 | A WireGuard file without `DNS` or `PresharedKey`, with several `[Peer]` sections, with an `Address` such as `10.0.0.2/24` or with a host name as `Endpoint` ends in a traceback. `PersistentKeepalive` is ignored. | run | Accept all of these files. This is a compatible extension. |
| F26 | The DNS servers in a WireGuard file never reach the next namespace. They are stored in a child process and lost when it ends, which leaves an empty `resolv.conf`. | run | Pass them on. |
| F27 | The `timeout` property of the SSH hop is ignored. The timeout is always 30 seconds. | code | Respect it. |
| F28 | The script hop does not support the common `dns` property: the list is exported as `PALLIUM_SCRIPT_DNS`, so the script cannot be started. Numbers and booleans as extra properties fail in the same way. | run | Support `dns`, and convert numbers and booleans to strings. |
| F29 | The native `openconnect` hop is a stub. It is not registered as a hop type, and it would only run `openconnect` without arguments. The documented way is `extra/scripts/openconnect`. | run | Keep the script. The hop type reports an error that points to it. |
| F30 | If an OpenVPN server asks for credentials and the profile contains none, the hop fails with an `AttributeError`. | run | Report that a username and password are required. |
| F31 | Proxy usernames and passwords that contain `/` produce an invalid proxy URL. | run | Escape all reserved characters. |
| F32 | The DNS proxy for `tcp://` servers exits when a server refuses a connection. After that, no DNS query in the session is answered. | run | Answer with an error and keep running. |
| F33 | According to `doc/overview.md`, the `user` property of the Tor hop is passed to Tor as `--User`. In fact, pallium itself switches to that user, only when it runs as root, and `nobody` is the default. | code | Keep the behavior and correct the documentation. |
| F34 | `audio: true` only mounts the PulseAudio directory of the calling user. The Unix socket proxy described in the README exists in `pallium/audio.py`, but nothing calls it. | code | Implement the documented proxy. |
| F35 | `pallium/graphics.py`, which gives another user access to the X server, is never called. | code | With `gui: "expose"`, pallium gives access to the user whom the property `user` selects. |
| F36 | The README mentions real user isolation with root privileges, but no property selects a user: `Profile.user` is always `None`. | code | Implement it, or remove it from the documentation. |
| F37 | Blacklisting a regular file fails with an `AttributeError`. Directories work. | run | Support files. |
| F38 | The skeleton directory is not copied for the temporary user `$tmp`. | code | Copy it. |
| F39 | The home of a virtual user is mounted at `/home/<name>`, not over the original home. `/var/cache` is not replaced by a `tmpfs`; like every path that is not whitelisted, it does not exist in the sandbox. | run | Keep the behavior and correct the documentation. |
| F40 | With gVisor, a command given as a string does not run through a shell. `"chromium"` works, `"chromium --incognito"` does not. | code | Run it through a shell, as without gVisor. |
| F41 | `unpriv_user_ns: false` cannot be combined with `gvisor: true`. | code | Support it. |
| F42 | `gvisor-init` tests for `--controlling-terminal` the wrong way round, so every other argument triggers the action. pallium never uses its options `--mount-root`, `--exec-file` and `--rm`. | code | pallium itself takes the place of `gvisor-init`. Drop the unused options. |
| F43 | `gui: "expose"` fails if `DISPLAY` contains a screen number, as in `:0.0`, and does nothing if `DISPLAY` is not a local display. | run | Parse `DISPLAY` completely, and report other displays. |
| F44 | Port forwarding works only with slirpnetstack. With slirp4netns, it ends in a traceback; as root without `force_slirp`, it is silently ignored. The FAQ still calls it a future idea. | code | Support it in every mode, or report an error. Document the property. |
| F45 | `outbound_interface` has an effect only as root and without slirp. Otherwise, it is silently ignored. | code | Support it in every mode, or report an error. |
| F46 | Ending a session as root does not restore the network completely. IP forwarding stays enabled, and the `pallium` table remains. If the host had no `FORWARD` chain in its `filter` table, the new one remains as well, with the policy `drop`. | code | Restore the original state. |
| F47 | pallium waits one second for slirpnetstack instead of checking that it is ready. | code | Check for readiness. |
| F48 | Namespaces that were entered in the calling process cannot be left again: `NetworkNamespace.exit` fails with a `TypeError`. | run | Do not offer it. Go programs cannot switch all namespaces of a running process. |
| F49 | `examples/tor.py` does not run, because the constructor of `Profile` has changed. The option `enter=True` that it mentions no longer exists. | run | Write a new example for the Go API. |
| F50 | Two of the three tests in `tests/test_config.py` fail on `master`: they use an old form of the decorator and the old property name `networking`. The third one needs Xpra. | run | Port them with the current names. |
| F51 | Most tests in `tests/test_api.py` need a server on the internet, and the CI workflow creates one at DigitalOcean. The code that deletes the server is commented out. | code | Use local servers only. They are in `test/services`. |
| F52 | According to the README, `install.sh` installs slirp4netns. In fact, it installs slirpnetstack and gVisor. | code | Correct the documentation. |
| F53 | The section "File System" in `doc/overview.md` consists of a TODO. The properties of the SSH hop, the script, PPP and dummy hops, and most properties of `network` and `sandbox` are undocumented. | code | Document them. |
| F54 | `install.sh` and `dist/build.sh` cannot download gVisor any more: since the release `20260831.0`, there is no separate file `runsc`, only the archive `gvisor.tar.bz2`. `runsc` needs the programs in its directory `gvisor-bin`. | run | Install the whole archive. |
| F55 | The port of a DNS server without `tcp://`, and the password of a proxy without a username, are silently ignored. | run | Report an error. |
| F56 | A path rule of the sandbox that is not absolute, such as `~/.ssh`, is silently ignored if it matches nothing in the current directory. If it does match, the session fails with an `AssertionError`. | run | Report an error. |
| F57 | If a property appears twice in the same object of a profile, the last one silently wins. | run | Report an error. |
| F58 | With a current version of pyroute2, such as 0.9.8, no session starts as root: adding a firewall rule fails with an `AttributeError`. `setup.py` accepts all versions. Version 0.7.12 works. | run | Not affected, because the Go version does not use pyroute2. |
| F59 | `install.sh` installs the latest version of tun2socks. Version 2.7.0 reads the options `-device` and `-proxy` as `-d` and `-p`. It starts without an error, but all connections through SOCKS, HTTP, SSH and Tor hops hang. | run | Use `--device` and `--proxy`, which older versions accept as well. |
| F60 | If a VPN server announces an IPv6 DNS server, a bridge with `dhcp` has no DHCP server. pallium writes all DNS servers into the option for IPv4, so dnsmasq rejects its configuration and ends. The session continues without an error. | run | Announce IPv6 servers in router advertisements and over DHCPv6. pallium does not need dnsmasq any more, so it cannot end unnoticed. |
| F61 | Without root privileges, an SSH hop fails with "Bad owner or permissions" if there is a file in `/etc/ssh/ssh_config.d`. Current versions of systemd create one. `ssh` accepts these files only from root, who does not exist in the user namespace. | run | Give `ssh` files that belong to the user, for example as copies in the overlay on `/etc`. |
| F62 | The PPP hop does not wait for the connection. Programs start before the route and the DNS servers exist, so their first requests fail. | run | Wait until the connection is established. |
| F63 | As root, IPv6 does not work on the first link: the rule that keeps programs of the host away from the first namespace also drops the neighbor discovery. | run | Let packets pass that do not belong to a connection, such as those of the neighbor discovery. |
| F64 | With `eth_bridge`, neither the host nor other machines can use the bridge. Its addresses belong to an interface that the Ethernet bridge contains, and the kernel does not receive packets there. | run | Assign the addresses to the Ethernet bridge. |
| F65 | With the route `0.0.0.0/0` through the bridge, the computer cannot be reached from the internet any more, for example over SSH, because its answers leave through the hops. | code | Send the answers to connections from outside back the same way. |
| F66 | Packets that another program has marked use the bridge as well. For example, WireGuard on the host marks its own packets to choose their route. | code | Leave marked packets alone. |
| F67 | A program on the host can use the bridge only for destinations for which the main routing table has a route. IPv6 through the bridge therefore requires an IPv6 connection. | code | Add a routing rule for destinations without a route. |
| F68 | The first connection through a new link can hang for several seconds. pallium leaves the choice of the hardware addresses to the kernel, and on systems with systemd, udev replaces them a moment later. The other end of the link may still use the old one. | code | Choose the addresses when the interfaces are created. |
| F69 | Programs of the host cannot use the bridge if the reverse path filter is in its strict mode, for example on RHEL 9. According to the main routing table, the answers arrive on the wrong interface, so the kernel drops them. | code | Use the loose mode for the bridge. Mark the answers as well, because udev can restore the strict mode. |
| F70 | A session has the host name `pallium`, but the entries in an `.Xauthority` file usually belong to the name of the host. If an X11 server requires a cookie, programs without `gui` therefore cannot use it, although the documentation says that the socket is available. On many desktops, this does not matter, because the server accepts all programs of the user. | code | Make the entries available for the name of the session as well. |
| F71 | `firefox_wrapper.py` replaces the policies that an installation of Firefox already has, covers `/tmp`, and returns 0 even if the command failed. | code | Add the settings to the existing policies, change nothing else, and return the exit status. |
