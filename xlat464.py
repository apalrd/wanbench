#!/usr/bin/python3
#Simulation for 464xlat
#
# We are the PLAT (NAT64, RFC 6877), inside the wanbench namespace, translating with Tayga:
#
#   CPE (CLAT) --IPv6 to pref64--> nat64 (tun) --Tayga--> IPv4 from 169.254.64.0/20 --forward--> eth_wan
#                                                                                SNAT to nat_address
#
# - Tayga translates statelessly: each IPv6 source gets an address from its dynamic pool
#   (169.254.64.0/20), and IPv4 destinations are embedded in pref64 (RFC 6052)
# - The translated IPv4 comes back out of nat64 and is source NATed to the method's single
#   public address. Conntrack reverses the NAT of the replies, which are then routed back
#   into nat64 (by the pool route) for Tayga to translate back to IPv6
# - Tayga creates the nat64 tun when it starts, and the routes are added once it appears.
#   Tayga sends nothing until it has received a packet, so there is nothing to race. The
#   tun goes away when Tayga exits
# - Tayga's output is read in the main loop and printed with a [tayga] prefix
from utils import wan_type
from scapy.layers.inet6 import ICMPv6NDOptPREF64
from pyroute2 import IPRoute
from netns import WAN_IFNAME, NamespaceError, _nft
import ipaddress
import subprocess
import tempfile
import shutil
import fcntl
import time
import os

# PREF64 option prefix length codes (RFC 8781)
PREF64_PLC = {96: 0, 64: 1, 56: 2, 48: 3, 40: 4, 32: 5}

TUN_IFNAME = "nat64"
# Tayga's own IPv4 address (source of the ICMPv4 errors it generates, answers pings)
# (192.0.0.8, reserved for IPv4 dummy addresses, e.g. ICMP errors from translators: RFC 7600)
TAYGA_ADDR = "192.0.0.8"
# Addresses Tayga maps IPv6 hosts (CLATs) to
DYNAMIC_POOL = "169.254.64.0/20"
NFT_TABLE = "ip xlat464"
# Seconds to wait for Tayga to exit on SIGTERM before killing it
STOP_TIMEOUT = 5
# Seconds to wait for Tayga to create the tun
START_TIMEOUT = 5


class xlat464(wan_type):
    name = "464xlat"

    # Validate arguments (options are already validated by the profile parser)
    def __new__(cls, args, opts):
        #Validation successful
        return super().__new__(cls)

    # Init 464xlat object from args / profile options
    def __init__(self, args, opts):
        self.debug = args.debug
        self.iface = args.interface
        self.pref64 = args.upstream.ipv6.pref64
        self.ra_pref64 = args.upstream.ipv6.ra_pref64
        # Public address the NAT64 NATs to
        self.nat_address = opts.nat_address
        self.tayga = shutil.which("tayga")
        self.conf = None      # temporary Tayga config file
        self.proc = None      # Tayga daemon
        self.buf = b""        # partial line of Tayga output
        if self.debug: print(f"464XLAT Pref64 is {self.pref64}, in RA: {self.ra_pref64}, NAT to {self.nat_address}")

    def log(self, msg):
        if self.debug: print(f"[xlat464] {msg}")

    def ra_options(self, lifetime):
        # NAT64 prefix in RAs (RFC 8781). There is no DHCPv6 option for it, so dhcp6_request
        # adds nothing
        if not self.ra_pref64 or self.pref64.prefixlen not in PREF64_PLC:
            return []
        # Lifetime in units of 8 seconds, at most 8191
        return [ICMPv6NDOptPREF64(scaledlifetime=min(lifetime // 8, 8191), plc=PREF64_PLC[self.pref64.prefixlen],
                                  prefix=str(self.pref64.network_address))]

    def _config(self):
        # Tayga's IPv6 address is TAYGA_ADDR mapped into the prefix, and no address is
        # needed on the tun itself. wkpf-strict no: allow non-global IPv4 (e.g. TAYGA_ADDR,
        # or a private test network) with the well known prefix
        return (f"tun-device {TUN_IFNAME}\n"
                f"ipv4-addr {TAYGA_ADDR}\n"
                f"prefix {self.pref64}\n"
                f"wkpf-strict no\n"
                f"dynamic-pool {DYNAMIC_POOL}\n"
                f"log drop reject icmp self\n")

    def setup(self):
        """Set up the NAT64 (call inside the namespace). Call close() to stop Tayga."""
        if self.tayga is None:
            raise NamespaceError("tayga not found on PATH, it is needed for 464xlat")
        self.conf = tempfile.NamedTemporaryFile("w", prefix="wanbench-tayga-", suffix=".conf", delete=False)
        self.conf.write(self._config())
        self.conf.close()
        self.log(f"Tayga config {self.conf.name}:\n{self._config()}")

        # Run in the foreground, logging to stdout (-d adds debug messages). In its own
        # session, so Ctrl-C does not stop it before close()
        cmd = [self.tayga, "-c", self.conf.name] + (["-d"] if self.debug else ["--nodetach", "--stdout"])
        self.proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, start_new_session=True)
        fd = self.proc.stdout.fileno()
        fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) | os.O_NONBLOCK)

        with IPRoute() as ipr:
            idx = self._wait_tun(ipr)
            ipr.link("set", index=idx, state="up")
            for dst in (str(self.pref64), DYNAMIC_POOL, f"{TAYGA_ADDR}/32"):
                ipr.route("add", dst=dst, oif=idx)
                self.log(f"route {dst} dev {TUN_IFNAME}")
            # Nothing behind the NAT address but conntrack: anything else to it is not bounced
            # back to the default namespace (whose route to the public pool points here)
            ipr.route("add", dst=f"{self.nat_address}/32", type="unreachable")

        # Source NAT for everything from Tayga: the translated IPv4 from the pool, and ICMP
        # errors from TAYGA_ADDR (create and delete first, in case it exists)
        _nft(f"table {NFT_TABLE} {{}}\ndelete table {NFT_TABLE}\n"
             f"table {NFT_TABLE} {{\n  chain postrouting {{\n"
             f"    type nat hook postrouting priority srcnat; policy accept;\n"
             f'    iifname "{TUN_IFNAME}" oifname != "{TUN_IFNAME}" snat to {self.nat_address}\n'
             f"  }}\n}}\n")
        print(f"464XLAT NAT64 {self.pref64} on {TUN_IFNAME} (Tayga pid {self.proc.pid}), "
              f"pool {DYNAMIC_POOL} NAT to {self.nat_address} via {WAN_IFNAME}")

    def _wait_tun(self, ipr):
        # Index of the tun once Tayga has created it. Raises NamespaceError (with Tayga's
        # output) if Tayga exits or does not create it in time
        deadline = time.monotonic() + START_TIMEOUT
        while True:
            idx = ipr.link_lookup(ifname=TUN_IFNAME)
            if idx:
                return idx[0]
            if self.proc.poll() is not None or time.monotonic() > deadline:
                try:
                    out = self.proc.stdout.read() or b""
                except BlockingIOError:
                    out = b""
                status = "did not create" if self.proc.poll() is None else f"exited with status {self.proc.returncode} without creating"
                raise NamespaceError(f"Tayga {status} {TUN_IFNAME}:\n{(self.buf + out).decode(errors='replace').strip()}")
            time.sleep(0.05)

    def handlers(self):
        if self.proc is None or self.proc.stdout is None:
            return {}
        return {self.proc.stdout: self._read}

    def _read(self):
        try:
            data = os.read(self.proc.stdout.fileno(), 4096)
        except BlockingIOError:
            return
        if not data:
            # Tayga exited (or closed its output)
            self._flush()
            self.proc.stdout.close()
            self.proc.stdout = None
            code = self.proc.poll()
            print(f"[tayga] Warning: Tayga exited{'' if code is None else f' with status {code}'}, "
                  f"464XLAT is not translating")
            return
        self.buf += data
        *lines, self.buf = self.buf.split(b"\n")
        for line in lines:
            self._print(line)

    def _print(self, line):
        line = line.decode(errors="replace").rstrip()
        if line:
            print(f"[tayga] {line}")

    def _flush(self):
        if self.buf:
            self._print(self.buf)
            self.buf = b""

    def close(self):
        """Stop Tayga (before the namespace is removed). Safe to call more than once."""
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(STOP_TIMEOUT)
                except subprocess.TimeoutExpired:
                    print(f"Tayga did not exit in {STOP_TIMEOUT}s, killing it")
                    self.proc.kill()
                    self.proc.wait()
            # Its last words
            if self.proc.stdout is not None:
                try:
                    self.buf += self.proc.stdout.read() or b""
                except (BlockingIOError, ValueError):
                    pass
                self._flush()
                self.proc.stdout.close()
                self.proc.stdout = None
            self.log(f"Tayga exited with status {self.proc.returncode}")
            self.proc = None
        if self.conf is not None:
            try:
                os.unlink(self.conf.name)
            except OSError:
                pass
            self.conf = None

    # Teardown NAT64
    def __del__(self):
        # The tun, routes and nft table go with the namespace
        try:
            self.close()
        except Exception:
            pass
