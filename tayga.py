#!/usr/bin/python3
# Tayga (stateless NAT64 / SIIT translator) daemon, shared by the methods that translate
#
# - Writes a temporary config file and runs Tayga in the foreground, inside the namespace
#   (in its own session, so Ctrl-C does not stop it before close())
# - Tayga's output is read in the main loop (handlers()) and printed with a [tayga <tun>]
#   prefix. With wanbench -d, Tayga is run with -d (debug messages)
# - Tayga creates its tun when it starts, and start() brings it up and adds the routes
#   once it appears. Tayga sends nothing until it has received a packet, so there is
#   nothing to race. The tun goes away when Tayga exits
# - Tayga reads the tun's MTU once, when it starts. To use another MTU than the default
#   1500, the tun is created first (tayga --mktun), its MTU set, and then Tayga started
#   on it. That tun is persistent, so close() deletes it
from pyroute2 import IPRoute
from netns import NamespaceError
import subprocess
import tempfile
import shutil
import fcntl
import time
import os

# Tayga's own IPv4 address (source of the ICMPv4 errors it generates, answers pings)
# (192.0.0.8, reserved for IPv4 dummy addresses, e.g. ICMP errors from translators: RFC 7600)
TAYGA_ADDR = "192.0.0.8"
# Seconds to wait for Tayga to exit on SIGTERM before killing it
STOP_TIMEOUT = 5
# Seconds to wait for Tayga to create the tun
START_TIMEOUT = 5


class Tayga:
    """One Tayga daemon, translating on tun.

    prefix: the RFC 6052 prefix (ipaddress.IPv6Network) IPv4 addresses are mapped into
    maps: list of (IPv4 address, IPv6 address) static 1:1 mappings
    dynamic_pool: IPv4 network to map other IPv6 sources to, or None for no pool
    routes: destinations (strings) to route into the tun once it is up
    mtu: MTU of the tun, or None for Tayga's default (1500)
    """

    def __init__(self, tun, prefix, maps=(), dynamic_pool=None, routes=(), mtu=None, debug=False):
        self.tun = tun
        self.prefix = prefix
        self.maps = list(maps)
        self.dynamic_pool = dynamic_pool
        self.routes = list(routes)
        self.mtu = mtu
        self.debug = debug
        self.tag = f"[tayga {tun}]"
        self.tayga = shutil.which("tayga")
        self.conf = None      # temporary Tayga config file
        self.proc = None      # Tayga daemon
        self.buf = b""        # partial line of Tayga output
        self.persistent = False   # tun created with --mktun (deleted by close())

    def log(self, msg):
        if self.debug: print(f"{self.tag} {msg}")

    def config(self):
        # Tayga's IPv6 address is TAYGA_ADDR mapped into the prefix, and no address is
        # needed on the tun itself. wkpf-strict no: allow non-global IPv4 (e.g. TAYGA_ADDR,
        # or a private test network) with the well known prefix
        return (f"tun-device {self.tun}\n"
                f"ipv4-addr {TAYGA_ADDR}\n"
                f"prefix {self.prefix}\n"
                f"wkpf-strict no\n"
                + (f"dynamic-pool {self.dynamic_pool}\n" if self.dynamic_pool else "")
                + "".join(f"map {v4} {v6}\n" for v4, v6 in self.maps)
                + f"log drop reject icmp self\n")

    def start(self):
        """Start Tayga and route into its tun (call inside the namespace). Returns the tun's index.

        Raises NamespaceError if Tayga cannot be started. Call close() to stop it.
        """
        if self.tayga is None:
            raise NamespaceError("tayga not found on PATH")
        self.conf = tempfile.NamedTemporaryFile("w", prefix=f"wanbench-tayga-{self.tun}-", suffix=".conf", delete=False)
        self.conf.write(self.config())
        self.conf.close()
        self.log(f"config {self.conf.name}:\n{self.config()}")

        with IPRoute() as ipr:
            if self.mtu is not None:
                # Create the tun first, to set its MTU before Tayga reads it
                result = subprocess.run([self.tayga, "-c", self.conf.name, "--mktun"], stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                out = result.stdout.decode(errors="replace").strip()
                if out: self.log(out)
                if result.returncode != 0 or not ipr.link_lookup(ifname=self.tun):
                    raise NamespaceError(f"tayga --mktun failed to create {self.tun}:\n{out}")
                self.persistent = True
                ipr.link("set", index=ipr.link_lookup(ifname=self.tun)[0], mtu=self.mtu)

            # Run in the foreground, logging to stdout (-d adds debug messages)
            cmd = [self.tayga, "-c", self.conf.name] + (["-d"] if self.debug else ["--nodetach", "--stdout"])
            self.proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT, start_new_session=True)
            fd = self.proc.stdout.fileno()
            fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) | os.O_NONBLOCK)

            idx = self._wait_tun(ipr)
            ipr.link("set", index=idx, state="up")
            for dst in self.routes:
                ipr.route("add", dst=dst, oif=idx)
                self.log(f"route {dst} dev {self.tun}")
        return idx

    def _wait_tun(self, ipr):
        # Index of the tun once Tayga has created it. Raises NamespaceError (with Tayga's
        # output) if Tayga exits or does not create it in time. A tun made by --mktun
        # exists already, so also give Tayga a moment to fail on its config
        deadline = time.monotonic() + START_TIMEOUT
        if self.persistent:
            time.sleep(0.2)
        while True:
            idx = ipr.link_lookup(ifname=self.tun)
            if idx and self.proc.poll() is None:
                return idx[0]
            if self.proc.poll() is not None or time.monotonic() > deadline:
                try:
                    out = self.proc.stdout.read() or b""
                except BlockingIOError:
                    out = b""
                if self.proc.poll() is None:
                    status = f"did not create {self.tun}"
                else:
                    status = f"exited with status {self.proc.returncode}"
                raise NamespaceError(f"Tayga ({self.tun}) {status}:\n{(self.buf + out).decode(errors='replace').strip()}")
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
            print(f"{self.tag} Warning: Tayga exited{'' if code is None else f' with status {code}'}, "
                  f"{self.tun} is not translating")
            return
        self.buf += data
        *lines, self.buf = self.buf.split(b"\n")
        for line in lines:
            self._print(line)

    def _print(self, line):
        line = line.decode(errors="replace").rstrip()
        if line:
            print(f"{self.tag} {line}")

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
                    print(f"{self.tag} Tayga did not exit in {STOP_TIMEOUT}s, killing it")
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
        if self.persistent:
            # (it would also go with the namespace)
            try:
                with IPRoute() as ipr:
                    idx = ipr.link_lookup(ifname=self.tun)
                    if idx:
                        ipr.link("del", index=idx[0])
            except Exception as e:
                print(f"{self.tag} Failed to delete {self.tun}: {e}")
            self.persistent = False
        if self.conf is not None:
            try:
                os.unlink(self.conf.name)
            except OSError:
                pass
            self.conf = None

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass
