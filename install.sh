#!/bin/sh
#
# Installs pallium. See "Installation" in README.md.

set -eu
# Other users have to be able to use the installed files.
umask 022

# The files of the latest release. Must not end with a slash.
RELEASE_URL=https://github.com/blechschmidt/pallium/releases/latest/download

# Pallium looks for programs of other projects in LIBRARY before it looks elsewhere.
BINARIES=/usr/local/bin
LIBRARY=/usr/local/lib/pallium
GO=/usr/local/go

usage() {
  cat << EOF
Usage: install.sh [option]...

Builds pallium from this copy of its repository and installs it in $BINARIES,
together with the programs of other projects that it needs for its most common
uses, which are Tor and gVisor. This requires root privileges. The script asks
before every step.

Options:
  --noconfirm          Do not ask any questions.
  --dependencies-only  Install only the programs of other projects.
  --no-dependencies    Install only pallium.
  --test-dependencies  Also install what the integration tests need: Go and QEMU.
  --binary             Download the latest release instead of building pallium. It
                       contains Tor and gVisor. This does not require root
                       privileges.
  --help               Show this text.
EOF
}

fail() {
  echo "Error: $*" >&2
  exit 1
}

has() { command -v "$1" > /dev/null 2>&1; }

is_root() { [ "$(id -u)" -eq 0 ]; }

# read_answer: sets the variable answer to a line of the user. In "curl ... | sh", the shell reads this script from its standard input,
# so the answer comes from the terminal.
read_answer() {
  answer=
  if [ -e "$0" ]; then
    read -r answer || true
  else
    read -r answer < /dev/tty || true
  fi
}

# ask_continue <explanation>: ends the script unless the user agrees.
ask_continue() {
  echo "$1"
  [ "$CONFIRM" = 1 ] || return 0
  printf 'Do you want to continue? (y/n) '
  read_answer
  case $answer in
    y | Y) ;;
    *) exit 1 ;;
  esac
}

# distribution: prints the name of this distribution and of those on which it is based.
distribution() (
  [ -r /etc/os-release ] || exit 0
  # shellcheck source=/dev/null
  . /etc/os-release
  echo "${ID-} ${ID_LIKE-}"
)

# detect_package_manager: sets the variables PKGMGR, UPDATE and INSTALL. They are empty if the package manager is unknown.
detect_package_manager() {
  # Many distributions also contain the package managers of others, so their own one comes first.
  own=
  for name in $(distribution); do
    case $name in
      alpine) own="$own apk" ;;
      arch) own="$own pacman" ;;
      debian | ubuntu) own="$own apt-get" ;;
      fedora | rhel) own="$own dnf yum" ;;
      suse | opensuse*) own="$own zypper" ;;
    esac
  done
  PKGMGR=
  for name in $own zypper pacman apt-get apt dnf yum apk; do
    if has "$name"; then
      PKGMGR=$name
      break
    fi
  done
  UPDATE='' INSTALL=''
  case $PKGMGR in
    apk) UPDATE="apk update" INSTALL="apk add" ;;
    apt | apt-get) UPDATE="$PKGMGR update" INSTALL="$PKGMGR install -y" ;;
    dnf | yum) INSTALL="$PKGMGR install -y" ;;
    # Arch Linux does not support new packages on a system that is not up to date.
    pacman) UPDATE="pacman -Syu --noconfirm" INSTALL="pacman -S --needed --noconfirm" ;;
    zypper) UPDATE="zypper -n refresh" INSTALL="zypper -n install" ;;
  esac
  echo "Detected package manager: ${PKGMGR:-none}"
}

# install_pkg <package>...: installs packages of the distribution. The first call also updates the system.
install_pkg() {
  [ -n "$INSTALL" ] || fail "Failed to determine package manager. Install the following yourself, and run the script again: $*"
  if [ -n "$UPDATE" ]; then
    ask_continue "Your system will be updated using \"$UPDATE\"."
    $UPDATE
    UPDATE=
  fi
  ask_continue "\"$*\" will be installed using \"$INSTALL $*\"."
  # shellcheck disable=SC2086 # The command consists of several words.
  $INSTALL "$@"
}

# detect_architecture: sets GOARCH to the name that Go uses, and MACHINE to that in the names of the releases. They are empty if there
# are no such files.
detect_architecture() {
  GOARCH='' MACHINE=''
  case $(uname -m) in
    x86_64 | amd64) GOARCH=amd64 MACHINE=x86_64 ;;
    aarch64 | arm64) GOARCH=arm64 MACHINE=aarch64 ;;
    armv7* | armv8l) GOARCH=arm MACHINE=armv7l ;;
    armv6*) GOARCH=arm ;;
    i?86) GOARCH=386 MACHINE=i386 ;;
    ppc64le | riscv64 | s390x) GOARCH=$(uname -m) MACHINE=$(uname -m) ;;
  esac
}

# download <URL> <file>
download() {
  if has curl; then
    curl --fail --silent --show-error --location --retry 3 --output "$2" "$1"
  elif has wget; then
    wget -q -O "$2" "$1"
  else
    fail "curl or wget are required. Aborting."
  fi || fail "$1 cannot be downloaded."
}

# checksum <file>
checksum() { sha256sum < "$1" | cut -d ' ' -f 1; }

# find_pinned <program>: sets URL and CHECKSUM to the version of a program that the releases of pallium contain or that compiles them.
find_pinned() {
  URL='' CHECKSUM=''
  while read -r program architecture sum url; do
    if [ "$program" = "$1" ] && [ "$architecture" = "$GOARCH" ]; then
      URL=$url CHECKSUM=$sum
    fi
  done < dist/downloads.txt
}

# download_pinned <file>: downloads what find_pinned has found.
download_pinned() {
  has curl || has wget || install_pkg curl
  download "$URL" "$1"
  [ "$(checksum "$1")" = "$CHECKSUM" ] || fail "$URL has an unexpected content."
}

# install_file <mode> <source> <target>: replaces a file in one step, even if it is being used.
install_file() {
  mkdir -p "$(dirname "$3")"
  NEW=$(mktemp "$3.XXXXXX")
  # In contrast to a file that is moved there, SELinux treats this one like all others in the directory.
  cat "$2" > "$NEW"
  chmod "$1" "$NEW"
  mv -f "$NEW" "$3"
  NEW=
}

# install_pallium <file> <directory>: installs the program, unless it cannot run on this system.
install_pallium() {
  mkdir -p "$2"
  NEW=$(mktemp "$2/.pallium.XXXXXX")
  cat "$1" > "$NEW"
  chmod 0755 "$NEW"
  "$NEW" --help > /dev/null || fail "Pallium does not run on this system."
  remove_python_version
  mv -f "$NEW" "$2/pallium"
  NEW=
  echo "Pallium has been installed as $2/pallium."
}

# Former versions of pallium were written in Python. If they were removed later, the new program would disappear as well.
remove_python_version() (
  cd /
  location=
  if has python3; then
    location=$(python3 -m pip show pallium-sandbox 2> /dev/null | sed -n 's/^Location: //p')
  fi
  if [ -z "$location" ]; then
    return
  fi
  if [ ! -w "$location" ]; then # The new program is in the home directory, so both can exist.
    echo "The Python version of pallium remains in $location, because only root can remove it."
    return
  fi
  ask_continue "The Python version of pallium will be removed using \"python3 -m pip uninstall pallium-sandbox\"."
  PIP_BREAK_SYSTEM_PACKAGES=1 python3 -m pip uninstall --yes pallium-sandbox
)

# allow_user_namespaces <directory>: without this, only root can use pallium on Ubuntu since version 23.10. Every other program needs
# an AppArmor profile there before it can create user namespaces.
allow_user_namespaces() {
  profile=/etc/apparmor.d/pallium
  restricted=$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2> /dev/null) || restricted=0
  if [ "$restricted" = 0 ] || [ -e "$profile" ] || ! has apparmor_parser; then
    return
  fi
  ask_continue "The AppArmor profile $profile will be created, which allows pallium to create user namespaces. Otherwise, only root could use it on this system."
  NEW=$profile # If something fails, it does not remain. Otherwise, the script would not create it again.
  cat > "$profile" << EOF
abi <abi/4.0>,
include <tunables/global>

profile pallium "$1/pallium" flags=(unconfined) {
  userns,

  include if exists <local/pallium>
}
EOF
  apparmor_parser --replace "$profile"
  NEW=
}

install_binary() {
  case $MACHINE in
    '') fail "There is no release for this architecture: $(uname -m)" ;;
    x86_64 | aarch64) file=pallium-$MACHINE-bundle-linux ;;
    *) file=pallium-$MACHINE-linux ;;
  esac
  directory=$HOME/.local/bin
  if is_root; then
    directory=$BINARIES
  fi
  # This is often a part of other scripts, so it only asks if somebody can see the question.
  [ -t 1 ] || CONFIRM=0
  if [ "$CONFIRM" = 1 ]; then
    printf 'Installation directory [Default: %s]: ' "$directory" >&2
    read_answer
    case $answer in
      '') ;;
      "~"/*) directory=$HOME/${answer#"~/"} ;;
      *) directory=$answer ;;
    esac
  fi

  download "$RELEASE_URL/$file" "$WORK/$file"
  download "$RELEASE_URL/SHA256SUMS" "$WORK/SHA256SUMS"
  [ "$(checksum "$WORK/$file")" = "$(sed -n "s/ [ *]$file\$//p" "$WORK/SHA256SUMS")" ] ||
    fail "$RELEASE_URL/$file does not match its checksum."
  install_pallium "$WORK/$file" "$directory"
  case :$PATH: in
    *:"$directory":*) ;;
    *) echo "This directory is not in your PATH." ;;
  esac
  if [ "$file" = "pallium-$MACHINE-linux" ]; then
    echo "For this architecture, the release does not contain Tor. Install it with your package manager if you need it."
  fi
  if is_root; then
    allow_user_namespaces "$(cd "$directory" && pwd -P)"
  fi
}

# find_go: sets the variable go to the path of a Go installation that can compile pallium. Since version 1.21, Go downloads the
# version that a project needs.
find_go() {
  for go in go "$GO/bin/go"; do
    version=$(GOTOOLCHAIN=local "$go" env GOVERSION 2> /dev/null) || continue
    version=${version#go1.}
    version=${version%%[!0-9]*}
    if [ "${version:-0}" -ge 21 ]; then
      return 0
    fi
  done
  return 1
}

# unpack_go <directory> <target>: downloads Go and unpacks it into the subdirectory go. The target is where it will be used.
unpack_go() {
  find_pinned go
  [ -n "$URL" ] || fail "Go 1.21 or later is required. Install it from https://go.dev/dl/."
  ask_continue "$URL will be downloaded and extracted to $2."
  download_pinned "$WORK/go.tar.gz"
  tar -x -z -o -f "$WORK/go.tar.gz" -C "$1"
  rm "$WORK/go.tar.gz"
}

build_pallium() {
  ask_continue "Pallium will be compiled and installed as $BINARIES/pallium."
  if ! find_go; then
    echo "Go is needed for this, but it will not remain on your system."
    unpack_go "$WORK" "$WORK/go"
    go=$WORK/go/bin/go
  fi
  echo "Compiling pallium. This can take a few minutes."
  # Nothing remains of the modules and of the results of the compiler. Git usually refuses to use the repository of another user, but
  # its state becomes a part of the version.
  GOTOOLCHAIN=auto GOPATH="$WORK/modules" GOCACHE="$WORK/cache" GOFLAGS=-modcacherw CGO_ENABLED=0 \
    GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="$PWD" \
    "$go" build -trimpath -ldflags="-s -w" -o "$WORK/pallium" ./cmd/pallium
  install_pallium "$WORK/pallium" "$BINARIES"

  install_file 0644 extra/completions/bash/pallium /etc/bash_completion.d/pallium
  mkdir -p /etc/pallium/profiles
  if ! has_profile tor; then # The user may have changed it.
    install_file 0600 extra/profiles/tor.json /etc/pallium/profiles/tor.json
  fi
}

# has_profile <name>: checks whether root has a profile with this name, whatever its format is.
has_profile() {
  for extension in yml yaml json; do
    if [ -e "/etc/pallium/profiles/$1.$extension" ]; then
      return 0
    fi
  done
  return 1
}

install_tor() {
  if has tor; then
    return
  fi
  # The distributions that are based on Red Hat Enterprise Linux only have Tor in this additional repository.
  case " $(distribution) " in
    " rhel "*) install_pkg "https://dl.fedoraproject.org/pub/epel/epel-release-latest-$(rpm -E '%{rhel}').noarch.rpm" ;;
    *" rhel "*) install_pkg epel-release ;;
  esac
  install_pkg tor
  if has systemctl && systemctl --quiet is-active tor; then
    echo "The package has started Tor as a service, which pallium does not need. You can stop it with \"systemctl disable --now tor\"."
  fi
}

install_gvisor() {
  find_pinned gvisor
  if [ -z "$URL" ]; then
    echo "gVisor does not support this architecture."
    return
  fi
  # The file says which version is installed.
  installed=$LIBRARY/gvisor.sha256
  if [ "$(cat "$installed" 2> /dev/null)" = "$CHECKSUM" ]; then
    return
  fi
  # If the last installation has been interrupted, pallium still prefers the incomplete one.
  if [ ! -e "$LIBRARY/runsc" ] && has runsc; then
    echo "Pallium uses $(command -v runsc). This script would install the version of gVisor with which pallium has been tested."
    return
  fi
  ask_continue "$URL will be downloaded and extracted to $LIBRARY."
  has bzip2 || install_pkg bzip2
  download_pinned "$WORK/gvisor.tar.bz2"
  mkdir "$WORK/gvisor"
  tar -x -j -o -f "$WORK/gvisor.tar.bz2" -C "$WORK/gvisor"
  rm -rf "$installed" "$LIBRARY/gvisor-bin"
  for file in "$WORK/gvisor/runsc" "$WORK/gvisor/gvisor-bin"/*; do
    install_file 0755 "$file" "$LIBRARY/${file#"$WORK/gvisor/"}"
  done
  echo "$CHECKSUM" > "$installed"
}

install_test_dependencies() {
  qemu=
  if ! has qemu-system-x86_64 || ! has qemu-img; then
    case $PKGMGR in
      apk) qemu="qemu-system-x86_64 qemu-img" ;;
      apt | apt-get) qemu="qemu-system-x86 qemu-utils" ;;
      dnf | yum) qemu="qemu-system-x86-core qemu-img" ;;
      pacman) qemu="qemu-system-x86 qemu-img" ;;
      zypper) qemu="qemu-x86 qemu-img" ;;
      *) qemu="qemu-system-x86_64 qemu-img" ;;
    esac
    # Red Hat Enterprise Linux and its derivatives only have a restricted version of QEMU, with another name.
    case " $(distribution) " in
      *" rhel "*) fail "The integration tests need the program qemu-system-x86_64, but this distribution has no package with it." ;;
    esac
  fi
  if ! find_go; then
    [ ! -e "$GO" ] || fail "$GO contains an old version of Go. Delete the directory, or install a newer version."
    NEW=$(mktemp -d "$GO.XXXXXX") # If something fails, Go must not remain incomplete.
    unpack_go "$NEW" "$GO"
    mv "$NEW/go" "$GO"
    rm -r "$NEW"
    NEW=
    go=$GO/bin/go
  fi
  if [ "$go" = "$GO/bin/go" ]; then # It is not in the PATH.
    mkdir -p "$BINARIES"
    ln -sf "$GO/bin/go" "$GO/bin/gofmt" "$BINARIES"
  fi
  if [ -n "$qemu" ]; then
    # shellcheck disable=SC2086 # These are several packages.
    install_pkg $qemu
  fi
}

clean_up() {
  if [ -n "$NEW" ]; then
    rm -rf "$NEW"
  fi
  if [ -n "$WORK" ]; then
    rm -rf "$WORK"
  fi
}

CONFIRM=1
FROM_SOURCE=1
INSTALL_PALLIUM=1
INSTALL_DEPENDENCIES=1
INSTALL_TEST_DEPENDENCIES=
for option in "$@"; do
  case $option in
    --noconfirm) CONFIRM=0 ;;
    --dependencies-only) INSTALL_PALLIUM= ;;
    --no-dependencies) INSTALL_DEPENDENCIES= ;;
    --test-dependencies) INSTALL_TEST_DEPENDENCIES=1 ;;
    --binary) FROM_SOURCE= ;;
    --help)
      usage
      exit
      ;;
    *) fail "Unknown option: $option. The option --help shows all of them." ;;
  esac
done

echo "Pallium Installation Script"

# A new file or directory next to the one that it will replace, and a directory for everything else that does not remain.
NEW=
WORK=
trap clean_up EXIT
trap 'exit 1' HUP INT TERM
# Some systems keep /tmp in the memory, which can be too small for the compiler.
WORK=$(mktemp -d "${TMPDIR:-/var/tmp}/pallium-install.XXXXXX")
detect_architecture

if [ -z "$FROM_SOURCE" ]; then
  [ -n "$INSTALL_PALLIUM" ] || fail "The option --binary installs pallium, so it cannot be combined with --dependencies-only."
  [ -z "$INSTALL_TEST_DEPENDENCIES" ] || fail "The option --binary cannot be combined with --test-dependencies."
  install_binary
  exit
fi

is_root || fail "You must be root."
[ -e "$0" ] || fail "Without the option --binary, this script needs the other files of the repository."
cd "$(dirname "$0")"
export DEBIAN_FRONTEND=noninteractive
detect_package_manager
if [ -n "$INSTALL_TEST_DEPENDENCIES" ]; then
  install_test_dependencies
fi
if [ -n "$INSTALL_DEPENDENCIES" ]; then
  install_tor
  install_gvisor
fi
if [ -n "$INSTALL_PALLIUM" ]; then
  build_pallium
  allow_user_namespaces "$BINARIES"
fi
if [ "$PKGMGR" = pacman ] && [ ! -e "/lib/modules/$(uname -r)" ]; then
  echo "The kernel has been updated. Restart the system before you use pallium."
fi
