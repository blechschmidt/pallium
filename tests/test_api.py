import ctypes
import ipaddress
import json
import logging
import os
import signal
import subprocess
import time
import unittest
import warnings

import requests
from pyroute2.iproute import IPRoute

import pallium.hops.tor
from pallium import netns
from pallium import security, runtime, sysutil, filesystem
from pallium.hops.hop import DnsTcpProxy
from pallium.hops.tor import TorHop
from pallium.nftables import NFTables, NFPROTO_INET
from pallium.profiles import Profile
from pallium.config import Configuration
import pallium.config as config


class PalliumTestCase(unittest.TestCase):
    """We ignore resource warnings because they include warnings about unterminated but desired background processes
    inside forks."""
    _first = True

    def setUp(self):
        # print('RUNNING TEST: %s' % self._testMethodName)
        warnings.simplefilter("ignore", ResourceWarning)
        warnings.simplefilter("ignore", DeprecationWarning)

    def tearDown(self):
        warnings.simplefilter("default", ResourceWarning)


class TestException(Exception):
    pass


def reload_resolvconf():
    try:
        libc = ctypes.CDLL('libc.so.6')
        res_init = libc.__res_init
        res_init(None)
        pass
    except:
        logging.error("Failed to reload resolvconf")


def fresh_resolvconf(f):
    def wrapper(*args, **kwargs):
        reload_resolvconf()
        return f(*args, **kwargs)

    return wrapper


def config_from_chain(chain):
    return config.Configuration(
        network=config.Network(
            chain=chain
        )
    )


def kill_openvpn_clients():
    """Kill the OpenVPN processes of pallium, but not the servers of the lab."""
    for pid, name in sysutil.ps():
        if name == 'openvpn':
            with open('/proc/%d/cmdline' % pid, 'rb') as f:
                is_client = b'--management' in f.read()
            if is_client:
                os.kill(pid, signal.SIGTERM)


class TestPythonInterface(PalliumTestCase):
    """These tests need the local servers of test/services. They run on the client of this lab:

        lab python3 test_api.py
    """
    lab = None
    ovpn_config_file = None

    @classmethod
    def setUpClass(cls):
        # The program lab sets this variable to the path of a file that describes all servers.
        description = os.environ.get('PALLIUM_LAB')
        if description is None:
            raise unittest.SkipTest('These tests need the servers of the test lab')
        with open(description) as f:
            cls.lab = json.load(f)
        # Tor does not transport UDP, so this must be the server that uses TCP.
        cls.ovpn_config_file = cls.lab['openvpn']['tcp']['config_file']

    def get_public_ips(self, service):
        """Get all public IP addresses of a server."""
        return [ipaddress.ip_address(self.lab[service][version]) for version in ('ipv4', 'ipv6')]

    @classmethod
    def require_net_admin(cls):
        if not security.is_sudo_or_root() and not runtime.has_net_caps():
            raise unittest.SkipTest('Test requires root permissions or CAP_NET_RAW and CAP_NET_ADMIN')

    @staticmethod
    def get_ip(version=None):
        """provider = 'https://%swtfismyip.com/text'
        prefix = {
            None: '',
            4: 'ipv4.',
            6: 'ipv6.'
        }[version]"""
        provider = 'https://%sipify.org'
        prefix = {
            None: 'api64.',
            4: 'api4.',
            6: 'api6.'
        }[version]
        result = requests.get(provider % prefix).text.strip()
        return result

    def get_ipv4(self):
        return self.get_ip(4)

    def get_ipv6(self):
        return self.get_ip(6)

    @fresh_resolvconf
    def test_pyroute(self):
        def run_in_ns():
            nft_ruleset = subprocess.check_output(['nft', 'list', 'ruleset'])
            assert b'pyroute_nftables_test' not in nft_ruleset

            with NFTables(nfgen_family=NFPROTO_INET) as nft:
                nft.table('add', name='pyroute_nftables_test')

            nft_ruleset = subprocess.check_output(['nft', 'list', 'ruleset'])
            assert b'pyroute_nftables_test' in nft_ruleset

            with NFTables(nfgen_family=NFPROTO_INET) as nft:
                nft.table('del', name='pyroute_nftables_test')

        with Profile(config.Configuration()) as session:
            session.execute(run_in_ns)

    @fresh_resolvconf
    def test_no_chain_no_dns(self):
        def run_in_ns():
            return requests.get('https://1.1.1.1', allow_redirects=False)

        with Profile(Configuration()) as session:
            result = session.execute(run_in_ns)
        assert result.ok

    @fresh_resolvconf
    def test_no_chain(self):
        """
        This test should always work if there is internet connectivity.

        If this test does not work, there is a deeper issue, e.g. the routing setup may have failed.
        """

        def run_in_ns():
            return self.get_ip()

        with Profile(Configuration()) as session:
            result = session.execute(run_in_ns)
        ipaddress.ip_address(result)
        assert True

    @fresh_resolvconf
    def test_tor_simple(self):
        """
        Connect to an IP address API using Tor and check whether the exit IP is a Tor node.
        """

        def check_tor():
            return requests.get('https://check.torproject.org/api/ip').json()

        with Profile(config.Configuration(
            network=config.Network(
                chain=[TorHop()]
            )
        )) as session:
            result = session.execute(check_tor)
        assert result['IsTor']

    @fresh_resolvconf
    def test_tor_onion_url(self):
        def check_tor():
            return requests.get('http://' + self.lab['tor']['onion']).status_code == 200

        with Profile(config.Configuration(
            network=config.Network(
                chain=[TorHop()]
            )
        )) as session:
            assert session.execute(check_tor)

    def _test_ssh_url(self, url, dns=None, allow_redirects=True, return_response=False):
        destination = self.lab['ssh']['username'] + '@' + self.lab['ssh']['ipv4']

        def check_connectivity():
            response = requests.get(url, allow_redirects=allow_redirects)
            if return_response:
                return response
            return response.text

        with Profile(
            config.Configuration(
                network=config.Network(
                    chain=[
                        pallium.hops.ssh.SshHop(destination, dns=dns)
                    ]
                ),
                run=config.Run()
            )
        ) as session:
            result = session.execute(check_connectivity)

        return result

    @fresh_resolvconf
    def test_ssh_no_dns(self):
        result = self._test_ssh_url('https://1.1.1.1', allow_redirects=False, return_response=True)
        assert result.ok

    @fresh_resolvconf
    def test_ssh_dns(self):
        result = json.loads(self._test_ssh_url('https://check.torproject.org/api/ip', dns=[DnsTcpProxy('1.1.1.1')]))
        assert ipaddress.ip_address(result['IP']) in self.get_public_ips('ssh')

    @fresh_resolvconf
    def test_openvpn(self):
        with Profile(config_from_chain([pallium.hops.openvpn.OpenVpnHop(config=self.ovpn_config_file)])) as session:
            result = session.execute(self.get_ip)
        assert ipaddress.ip_address(result) in self.get_public_ips('openvpn')

    @fresh_resolvconf
    def test_openvpn_ipv6(self):
        with Profile(config_from_chain([pallium.hops.openvpn.OpenVpnHop(config=self.ovpn_config_file)])) as session:
            result = session.execute(self.get_ipv6)

        assert ipaddress.ip_address(result) in self.get_public_ips('openvpn')

    @fresh_resolvconf
    def test_tor_openvpn_ipv4(self):
        with Profile(config_from_chain([TorHop(), pallium.hops.openvpn.OpenVpnHop(config=self.ovpn_config_file)])) as session:
            result = session.execute(self.get_ipv4)

        assert ipaddress.ip_address(result) in self.get_public_ips('openvpn')

    @fresh_resolvconf
    def test_socks5_dns_udp(self):
        server = self.lab['socks']
        socks5 = pallium.hops.socks.SocksHop((server['ipv4'], server['port']), server['username'], server['password'],
                                             dns=['1.1.1.1'])
        with Profile(config_from_chain([socks5])) as session:
            result = session.execute(self.get_ip)
        assert ipaddress.ip_address(result) in self.get_public_ips('socks')

    @fresh_resolvconf
    def test_http_no_dns(self):
        def check_connectivity():
            return requests.get('https://1.1.1.1', allow_redirects=False)

        server = self.lab['http_proxy']
        http = pallium.hops.socks.HttpHop((server['ipv4'], server['port']), server['username'], server['password'])
        with Profile(config_from_chain([http])) as session:
            result = session.execute(check_connectivity)
        assert result.ok

    @fresh_resolvconf
    def test_exception(self):
        def run():
            raise TestException

        with Profile(config_from_chain([])) as session:
            try:
                session.execute(run)
                assert False
            except TestException:
                pass

    @fresh_resolvconf
    def test_openvpn_custom_dns_resolv_conf(self):
        def inside_ns():
            with open('/etc/resolv.conf') as f:
                return f.read()

        with Profile(config_from_chain([pallium.hops.openvpn.OpenVpnHop(config=self.ovpn_config_file, dns=['1.2.3.4'])])) as session:
            result = session.execute(inside_ns)
            assert '1.2.3.4' in result

    @fresh_resolvconf
    def test_bridge_ipv4(self):
        self.require_net_admin()
        conf = config_from_chain([pallium.hops.openvpn.OpenVpnHop(config=self.ovpn_config_file)])
        conf.network.bridge = config.Bridge(routes=['0.0.0.0/0'], dhcp=False)
        with Profile(conf) as session:
            result = session.execute(lambda: self.get_ip(4))
        assert ipaddress.ip_address(result) in self.get_public_ips('openvpn')

    @fresh_resolvconf
    def test_bridge_ipv6(self):
        self.require_net_admin()
        conf = config_from_chain([pallium.hops.openvpn.OpenVpnHop(config=self.ovpn_config_file)])
        conf.network.bridge = config.Bridge(routes=['::/0'], dhcp=False)
        with Profile(conf) as session:
            result = session.execute(lambda: self.get_ip(6))
        assert ipaddress.ip_address(result) in self.get_public_ips('openvpn')

    @fresh_resolvconf
    def test_openvpn_ipv4_route_only(self):
        def inside_ns():
            result = self.get_ip(4)
            assert ipaddress.ip_address(result) in self.get_public_ips('openvpn')

            raised = False
            try:
                self.get_ip(6)
            except requests.exceptions.ConnectionError:
                raised = True
            assert raised

        conf = config_from_chain([pallium.hops.openvpn.OpenVpnHop(config=self.ovpn_config_file)])
        conf.network.routes = ['0.0.0.0/0']
        with Profile(conf) as session:
            session.execute(inside_ns)

    @fresh_resolvconf
    def test_bridge_dhcp(self):
        self._test_bridge_dhcp(False, False)

    @fresh_resolvconf
    def test_bridge_dhcp_dns(self):
        self._test_bridge_dhcp(True, False)

    """def test_bridge_eth(self):
        self._test_bridge_dhcp(False, True)"""

    def _test_bridge_dhcp(self, test_dns, test_eth_bridge):
        self.require_net_admin()
        dns = ['1.1.1.1'] if test_dns else None
        chain = [pallium.hops.openvpn.OpenVpnHop(config=self.ovpn_config_file, dns=dns)]
        if test_eth_bridge:
            bridge_name = None
        else:
            bridge_name = 'pmtestbri'
        conf = config_from_chain(chain)
        conf.network.bridge = config.Bridge(name=bridge_name)
        if test_eth_bridge:
            with IPRoute() as ip:
                ip.link('add', ifname='pmtestbri', kind='dummy')
            conf.network.bridge.eth_bridge = config.EthernetBridge(devices=['pmtestbri'])
        conf.network.bridge.dhcp = True
        try:
            with Profile(conf):
                read_from_child, write_to_parent = os.pipe()
                read_from_parent, write_to_child = os.pipe()
                pid = os.fork()
                if pid == 0:
                    os.close(read_from_child)
                    os.close(write_to_child)

                    sysutil.unshare(sysutil.CLONE_NEWNS | sysutil.CLONE_NEWNET | sysutil.CLONE_NEWPID)

                    # Do not propagate to parent.
                    sysutil.mount(b'', b'/', b'none', sysutil.MS_SLAVE | sysutil.MS_REC, None)

                    pid2 = os.fork()
                    if pid2 == 0:
                        # We create an overlay file system, so the /etc/resolv.conf of the main ns is not affected.
                        netns.MountInstruction('tmp', '/tmp', 'tmpfs').mount()
                        os.mkdir('/tmp/etc')
                        os.mkdir('/tmp/workdir')
                        filesystem.OverlayMount('/etc', '/tmp/etc', '/tmp/workdir').mount()
                        sysutil.write_blocking(write_to_parent, b'1')
                        sysutil.read_blocking(read_from_parent, 1)
                        subprocess.call(['dhclient', 'pmtestbri'])

                        # Due to duplicate address detection, the IP address can not be immediately assigned to a
                        # socket. Actually, the dhclient script should handle this.
                        # TODO: Investigate why it does not and implement a cleaner solution than sleep.
                        time.sleep(10)

                        sysutil.write_blocking(write_to_parent, ipaddress.ip_address(self.get_ipv4()).packed)
                        sysutil.write_blocking(write_to_parent, ipaddress.ip_address(self.get_ipv6()).packed)
                        os.close(read_from_parent)
                        os.close(write_to_parent)
                        sysutil.fork_exit(0)
                    else:
                        os.waitpid(pid2, 0)
                        sysutil.fork_exit(0)
                else:
                    os.close(write_to_parent)
                    os.close(read_from_parent)
                    sysutil.read_blocking(read_from_child, 1)
                    with IPRoute() as ip:
                        ip.link('set', ifname='pmtestbri', state='up', net_ns_pid=pid)
                    sysutil.write_blocking(write_to_child, b'1')
                    ipv4_addr = ipaddress.ip_address(sysutil.read_blocking(read_from_child, 4))
                    ipv6_addr = ipaddress.ip_address(sysutil.read_blocking(read_from_child, 16))
                    assert ipv4_addr in self.get_public_ips('openvpn')
                    assert ipv6_addr in self.get_public_ips('openvpn')
                    os.close(read_from_child)
                    os.close(write_to_child)
        finally:
            if test_eth_bridge:
                with IPRoute() as ip:
                    ip.link('del', ifname='pmtestbri')

    @fresh_resolvconf
    def test_openvpn_kill_switch(self):
        """
        Ensure that killing the OpenVPN process does not introduce a leak.

        This test first ensures that building an OpenVPN connection succeeds.
        Afterwards, a second connection is built and the OpenVPN process is killed,
        which should cause the connection to fail.

        """
        my_ip = ipaddress.ip_address(self.get_ipv4())
        ovpn_hop = pallium.hops.openvpn.OpenVpnHop(config=self.ovpn_config_file, dns=['1.1.1.1'])
        conf = config_from_chain([ovpn_hop])
        conf.network.kill_switch = False
        with Profile(conf) as session:
            vpn_ip = ipaddress.ip_address(session.execute(self.get_ipv4))
            assert vpn_ip in self.get_public_ips('openvpn')

            # OpenVPN may be run inside a PID namespace, so we don't know its real PID.
            # Killing all OpenVPN instances is not nice, but it's probably good enough for a dirty test.
            # TODO: Cleaner solution.
            # os.kill(ovpn_hop.pid, signal.SIGINT)

            kill_openvpn_clients()
            try:
                os.waitpid(ovpn_hop.pid, 0)
            except OSError:
                pass
            bypass_vpn_ip = ipaddress.ip_address(session.execute(self.get_ipv4))
            assert my_ip == bypass_vpn_ip

        ovpn_hop = pallium.hops.openvpn.OpenVpnHop(config=self.ovpn_config_file, dns=['1.1.1.1'])
        conf2 = config_from_chain([ovpn_hop])
        conf2.network.kill_switch = True
        with Profile(conf2) as session:
            vpn_ip = ipaddress.ip_address(session.execute(self.get_ipv4))
            assert vpn_ip in self.get_public_ips('openvpn')

            # os.kill(ovpn_hop.pid, signal.SIGINT)
            kill_openvpn_clients()
            try:
                os.waitpid(ovpn_hop.pid, 0)
            except OSError:
                pass
            with self.assertRaises(requests.exceptions.ConnectionError):
                session.execute(self.get_ipv4)


if __name__ == '__main__':
    Profile.quiet = False
    """if os.getuid() != 0:
        sys.stderr.write('The tests need to be run as root.\n')
        sys.exit(1)"""
    # logging.basicConfig(level=logging.DEBUG)
    unittest.main()
