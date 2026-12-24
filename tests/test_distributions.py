import ipaddress
import json
import os
import re
import shutil
import subprocess
import traceback
import unittest
from pathlib import Path
from tempfile import mkdtemp

import pallium.sysutil as sysutil
from pallium import security

PROJECT_ROOT = Path(__file__).parent.parent.resolve()


class Machine:
    quiet = True

    def __init__(self, ips, user='root'):
        self.ips = list(map(ipaddress.ip_address, ips))
        self.user = user

    def process_call(self, *args, **kwargs):
        if self.quiet:
            kwargs.setdefault('stderr', subprocess.DEVNULL)
            kwargs.setdefault('stdout', subprocess.DEVNULL)
        return subprocess.call(*args, **kwargs)

    def destroy(self):
        """Stop the machine and free allocated resources."""
        pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.destroy()

    def ssh(self, command, check_output=False, **kwargs):
        f = subprocess.check_output if check_output else self.process_call
        result = f(['ssh', '-o', 'StrictHostKeyChecking=no', self.get_ssh_destination(), *command],
                   preexec_fn=drop_privileges, **kwargs)
        return result

    def get_public_ips(self):
        """Get all public IP addresses of a machine."""
        return self.ips

    def get_ssh_destination(self):
        """Get the destination of the machine as supplied to ssh (in the form of [user@]host)."""
        return self.user + '@' + str(self.ips[0])


def drop_privileges():
    if not security.is_sudo_or_root():
        return
    try:
        sysutil.drop_privileges(sysutil.get_real_user(), True)
    except BaseException as e:
        traceback.print_exc()
        raise e


class VagrantMachine(Machine):
    """This type of machine is not portable at all. If you want to run the tests yourself, you need
    to implement your own machine and provisioner classes. For example, instead of using Vagrant, the APIs of cloud
    providers could be used."""
    vagrantfile_dir = None
    default_ssh_user = 'root'

    def upload(self, src, dst=None):
        if dst is None:
            dst = []
        else:
            dst = [dst]
        self.process_call(['vagrant', 'upload', '-c', os.path.abspath(src)] + dst, cwd=self.vagrantfile_dir,
                          preexec_fn=drop_privileges)

    def destroy(self):
        self.process_call(['vagrant', 'destroy', '-f'], cwd=self.vagrantfile_dir, preexec_fn=drop_privileges)

    def halt(self):
        self.process_call(['vagrant', 'halt'], cwd=self.vagrantfile_dir, preexec_fn=drop_privileges)

    def up(self):
        self.process_call(['vagrant', 'up'], cwd=self.vagrantfile_dir, preexec_fn=drop_privileges)

    @property
    def vbox_id(self):
        with open(os.path.join(self.vagrantfile_dir, '.vagrant', 'machines', 'default', 'virtualbox', 'id')) as f:
            return f.read().strip()

    @property
    def ssh_config_path(self):
        return os.path.join(self.vagrantfile_dir, 'ssh_config')

    def ssh(self, command, check_output=False, user=None, **kwargs):
        if user is None:
            if self.default_ssh_user is None:
                userprefix = ''
            else:
                userprefix = self.default_ssh_user + '@'
        else:
            userprefix = user + '@'
        f = subprocess.check_output if check_output else self.process_call
        result = f(['ssh', '-F', self.ssh_config_path, userprefix + 'default', *command], preexec_fn=drop_privileges,
                   **kwargs)
        return result

    def get_ssh_destination(self):
        return 'vagrant@%s' % str(self.get_public_ips()[0])

    def get_public_ips(self):
        ips = []
        ipaddr_output = self.ssh(['ip', 'addr', 'show', 'dev', 'ppp0'], check_output=True)
        for line in ipaddr_output.decode().splitlines():
            stripped = line.strip()
            search = re.match(r'inet6?\s(.*?)(?:\s|/|$)', stripped)
            if search:
                ip = ipaddress.ip_address(search.group(1))
                if ip.is_global:
                    ips.append(ip)
        return ips


class VagrantProvisioner:
    @staticmethod
    def provision_from_box_name(box_name):
        config = """Vagrant.configure("2") do |config|\n  config.vm.box = "%s"\nend\n""" % box_name
        tmp = mkdtemp()
        vagrantfile = os.path.join(tmp, 'Vagrantfile')
        with open(vagrantfile, 'w') as f:
            f.write(config)
        machine = VagrantProvisioner.provision(vagrantfile)
        os.unlink(vagrantfile)
        os.rmdir(tmp)
        return machine

    @staticmethod
    def provision(templatefile) -> VagrantMachine:
        machine = VagrantMachine()
        real_user = sysutil.get_real_user()
        sysutil.drop_privileges(real_user, temporary=True)
        machine.vagrantfile_dir = mkdtemp()
        script_dir = os.path.split(os.path.realpath(__file__))[0]
        if not os.path.isabs(templatefile):
            vagrantfile = os.path.join(script_dir, 'templates', templatefile)
        else:
            vagrantfile = templatefile
        shutil.copyfile(vagrantfile, os.path.join(machine.vagrantfile_dir, 'Vagrantfile'))
        home = sysutil.get_pw_entry(real_user).pw_dir
        sysutil.drop_privileges(os.getuid(), temporary=True)
        machine.process_call(['vagrant', 'box', 'update'], cwd=machine.vagrantfile_dir, preexec_fn=drop_privileges)
        machine.process_call(['vagrant', 'up'], cwd=machine.vagrantfile_dir, preexec_fn=drop_privileges)
        ssh_config = subprocess.check_output(['vagrant', 'ssh-config'], cwd=machine.vagrantfile_dir,
                                             preexec_fn=drop_privileges)
        with open(machine.ssh_config_path, 'wb') as f:
            f.write(ssh_config)
        with open(os.path.join(home, '.ssh', 'id_rsa.pub'), 'rb') as f:
            machine.ssh(['cat', '>>', '~/.ssh/authorized_keys'], check_output=True, input=f.read(), user='vagrant')
        machine.ssh(['sudo', 'mkdir', '/root/.ssh/'], user='vagrant')
        machine.ssh(['sudo', 'cp', '/home/vagrant/.ssh/authorized_keys', '/root/.ssh/authorized_keys'], user='vagrant')
        return machine


class TestInstallScript(unittest.TestCase):
    def _test_pallium(self, machine, path='pallium'):
        return machine.ssh(['sudo', path, 'exec', '--quiet', '--one-shot', 'tor',
                            'curl', 'https://check.torproject.org/api/ip'], check_output=True)

    def _install(self, machine):
        machine.ssh(['sudo', '/home/vagrant/pallium/install.sh', '--noconfirm'])

    def _test_distro(self, vagrant_box_name, pallium_path='pallium'):
        with VagrantProvisioner.provision_from_box_name(vagrant_box_name) as machine:
            machine.quiet = False
            machine.upload(PROJECT_ROOT)
            self._install(machine)
            machine.quiet = False
            for i in range(0, 2):
                try:
                    data = self._test_pallium(machine, pallium_path)
                    break
                except subprocess.CalledProcessError:
                    if i == 0:  # Kernel updates without restart may break pallium. Seen on Arch Linux.
                        machine.halt()
                        machine.up()
                    else:
                        raise

            assert json.loads(data)['IsTor']

    def test_fedora_latest(self):
        self._test_distro('bento/fedora-latest')

    def test_archlinux(self):
        self._test_distro('archlinux/archlinux')

    def test_debian_bullseye(self):
        self._test_distro('debian/bullseye64')

    def test_ubuntu_jammy(self):
        self._test_distro('ubuntu/jammy64')

    def test_centos_stream8(self):
        self._test_distro('centos/stream8', '/usr/local/bin/pallium')

    def test_opensuse_leap15(self):
        self._test_distro('opensuse/Leap-15.3.x86_64')


# Issues: https://pyinstaller.org/en/stable/runtime-information.html
# Glibc may be too new on the build system.
class TestPyinstallerBuild(TestInstallScript):
    @classmethod
    def setUpClass(cls):
        # subprocess.call([os.path.join(PROJECT_ROOT, 'dist', 'build.sh')])
        pass

    def _install(self, machine):
        machine.upload(os.path.join(PROJECT_ROOT, 'dist', 'bin', 'pallium'), '/home/vagrant/pallium-bin')
        machine.ssh(['sudo', '/home/vagrant/pallium/install.sh', '--dependencies-only', '--noconfirm'])
        machine.ssh(['sudo', 'install', '-m', '0755', '/home/vagrant/pallium-bin', '/usr/bin/pallium'])

    def test_centos_stream8(self):
        self._test_distro('centos/stream8')


if __name__ == '__main__':
    unittest.main()
