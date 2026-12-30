#!/bin/sh
# Provisions the golden image of the test virtual machines. cloud-init runs this script once, as root, in a virtual
# machine that was started from the unmodified Ubuntu cloud image. See test/README.md.
#
# Usage: provision.sh <base URL of the seed server>
#
# The script runs without a hardware accelerator on some machines, which makes the guest about ten times slower than the
# host. That is why it avoids work that the tests do not need, such as translations and manual pages.
set -eu

seed_url=$1
here=$(dirname "$0")

export DEBIAN_FRONTEND=noninteractive
export LC_ALL=C.UTF-8

# The harness shows the lines with this prefix as progress.
step() { echo "provision: $*"; }

# Keep the services of the installed packages from starting. The tests start their own instances.
prevent_service_start() {
  printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
  chmod 0755 /usr/sbin/policy-rc.d
}

configure_apt() {
  # All packages come from a snapshot of the archive, so that every image contains the same versions. The snapshot is
  # signed like the archive itself.
  cat > /etc/apt/sources.list.d/ubuntu.sources << EOF
Types: deb
URIs: https://snapshot.ubuntu.com/ubuntu/$(cat "$here/apt-snapshot")/
Suites: noble noble-updates noble-security
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
Check-Valid-Until: no
Targets: Packages
EOF
  rm -f /etc/apt/sources.list.d/*.list /etc/apt/apt.conf.d/50command-not-found /etc/apt/apt.conf.d/20apt-esm-hook.conf
  # By default, apt holds back some updates depending on the ID of the machine, so the images would differ.
  cat > /etc/apt/apt.conf.d/99pallium-test << EOF
APT::Get::Always-Include-Phased-Updates "1";
Acquire::Languages "none";
Acquire::Retries "5";
APT::Install-Recommends "false";
APT::Install-Suggests "false";
APT::Periodic::Enable "0";
Dpkg::Options { "--force-confold"; "--force-confdef"; };
EOF
  cat > /etc/dpkg/dpkg.cfg.d/99pallium-test << EOF
force-unsafe-io
path-exclude=/usr/share/man/*
path-exclude=/usr/share/doc/*
path-exclude=/usr/share/locale/*
path-exclude=/usr/share/info/*
path-exclude=/usr/share/lintian/*
EOF
  # The initial RAM disk stays as it is.
  sed -i 's/^update_initramfs=.*/update_initramfs=no/' /etc/initramfs-tools/update-initramfs.conf
  rm -f /var/lib/man-db/auto-update
}

# The archive contains the pinned programs that are not in Ubuntu. The harness has verified their checksums.
download_tools() {
  step "downloading the pinned programs"
  curl -fsS --retry 5 "$seed_url/tools.tar" | tar -x --no-same-owner -C /
}

install_packages() {
  step "updating the package lists"
  apt-get -q update
  # These packages interfere with the installation of others, or with shutting down.
  step "removing packages that are not needed"
  apt-get -q -y purge needrestart unattended-upgrades snapd lxd-installer
  step "installing the packages"
  # shellcheck disable=SC2046 # one argument per package
  apt-get -q -y install $(sed 's/#.*//' "$here/packages.txt")
  step "installing Zoom and the packages that it needs"
  apt-get -q -y install "$here/zoom.deb"
  rm "$here/zoom.deb"
  apt-get clean
  rm -rf /var/lib/apt/lists/*
}

install_browsers() {
  step "installing the browsers"
  tar -xf "$here/firefox.tar.xz" --no-same-owner -C /usr/lib
  rm "$here/firefox.tar.xz"
  ln -s ../lib/firefox/firefox /usr/bin/firefox
  unzip -q "$here/chromium.zip" -d /usr/lib
  rm "$here/chromium.zip"
  mv /usr/lib/chrome-linux /usr/lib/chromium
  chmod -R a+rX /usr/lib/chromium
  cat > /usr/bin/chromium << 'EOF'
#!/bin/sh
# As in the package of Debian, the files in /etc/chromium.d can add arguments.
for file in /etc/chromium.d/*; do
  [ ! -f "$file" ] || . "$file"
done
exec /usr/lib/chromium/chrome $CHROMIUM_FLAGS "$@"
EOF
  chmod 0755 /usr/bin/chromium
}

configure_system() {
  step "configuring the system"
  cat > /etc/sysctl.d/99-pallium-test.conf << EOF
# Ubuntu 24.04 restricts unprivileged user namespaces to programs with an AppArmor profile.
kernel.apparmor_restrict_unprivileged_userns = 0
kernel.apparmor_restrict_unprivileged_unconfined = 0
# A kernel bug must end the test instead of going unnoticed.
kernel.panic = 5
EOF

  # Keep the logs of the previous boot, to find out why the reboot timer had to restart the system.
  mkdir -p /var/log/journal /etc/systemd/journald.conf.d
  printf '[Journal]\nStorage=persistent\nSystemMaxUse=200M\nSyncIntervalSec=5s\n' \
    > /etc/systemd/journald.conf.d/pallium-test.conf

  # A service that does not stop must not delay the reboot timer for 90 seconds.
  mkdir -p /etc/systemd/system.conf.d /etc/systemd/user.conf.d
  printf '[Manager]\nDefaultTimeoutStopSec=15s\n' > /etc/systemd/system.conf.d/pallium-test.conf
  printf '[Manager]\nDefaultTimeoutStopSec=10s\n' > /etc/systemd/user.conf.d/pallium-test.conf

  # Tests of unprivileged features need /run/user/<uid> and a D-Bus session without a login.
  mkdir -p /var/lib/systemd/linger
  touch /var/lib/systemd/linger/tester

  # The connection of the harness must not be throttled when many tests connect at once.
  printf 'MaxStartups 100:30:200\nMaxSessions 100\nUseDNS no\nPrintMotd no\n' > /etc/ssh/sshd_config.d/10-pallium-test.conf

  # Without a menu, the boot loader does not wait after a failed or interrupted boot either.
  printf '%s\n' 'GRUB_TIMEOUT=0' 'GRUB_RECORDFAIL_TIMEOUT=0' 'GRUB_CMDLINE_LINUX_DEFAULT="console=ttyS0 mitigations=off"' \
    > /etc/default/grub.d/99-pallium-test.cfg
  update-grub
}

# Leave only the services that the tests need.
disable_services() {
  step "disabling services"
  # Servers that the packages above have enabled. The tests start their own instances.
  systemctl disable --no-reload danted.service dnsmasq.service ocserv.service openvpn.service squid.service tor.service
  systemctl --global mask pulseaudio.service pulseaudio.socket
  # Services that only slow down the start. Units that do not exist are masked, too, which does no harm.
  systemctl mask --no-reload apport.service apport-autoreport.path apt-daily.timer apt-daily-upgrade.timer \
    console-setup.service dmesg.service dpkg-db-backup.timer e2scrub_all.timer e2scrub_reap.service fstrim.timer \
    fwupd-refresh.timer getty@tty1.service grub-common.service grub-initrd-fallback.service keyboard-setup.service \
    lvm2-monitor.service man-db.timer ModemManager.service motd-news.timer multipathd.service multipathd.socket \
    networkd-dispatcher.service open-iscsi.service iscsid.socket open-vm-tools.service plymouth-quit-wait.service \
    plymouth-quit.service plymouth-read-write.service plymouth-start.service pollinate.service rsyslog.service \
    secureboot-db.service setvtrgb.service sysstat.service sysstat-collect.timer sysstat-summary.timer \
    systemd-timesyncd.service ua-reboot-cmds.service ubuntu-advantage.service ua-timer.timer udisks2.service \
    ufw.service update-notifier-download.timer update-notifier-motd.timer vgauth.service
}

# A missing program must not go unnoticed until a test fails, or is skipped, because of it.
check_programs() {
  step "checking the installed programs"
  missing=
  # shellcheck disable=SC2013 # each line contains a single word
  for program in $(sed 's/#.*//' "$here/programs.txt"); do
    command -v "$program" > /dev/null || missing="$missing $program"
  done
  if [ -n "$missing" ]; then
    echo "provision: error: missing programs:$missing"
    exit 1
  fi
}

finish() {
  step "cleaning up"
  rm -f /usr/sbin/policy-rc.d
  dpkg-query -W -f '${Package}\t${Version}\n' > "$here/packages.lock"
  # The image is started without cloud-init from now on.
  touch /etc/cloud/cloud-init.disabled
  rm -rf /tmp/* /var/tmp/*
  # The log of a virtual machine must not contain the provisioning. From now on, the journal is only kept in memory until
  # the next start.
  journalctl --relinquish-var
  rm -rf /var/log/journal/*
  fstrim / || true
  touch "$here/provisioned"
  sync
  step "done"
}

prevent_service_start
configure_apt
download_tools
install_packages
install_browsers
configure_system
disable_services
check_programs
finish
