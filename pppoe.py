#!/usr/bin/python3
# Link to the CPE: owns eth_cpe inside the wanbench namespace
#
# IPoE: eth_cpe gets a link-local address (from the kernel, EUI-64), an EUI-64 address
#       from the upstream on-link prefix, and the IPv4 gateway of the native / cgnat
#       method. The DHCP server runs on eth_cpe straight away.
#
# PPPoE: we are the access concentrator. The first CPE to complete discovery gets a
#       session, and an interface ppp_cpe once IPv6CP is up. Only then does the DHCP
#       server (RA / DHCPv6, no DHCPv4) run, on ppp_cpe. IPCP is only answered when a
#       method needs IPv4 on the link (native / cgnat), otherwise it is rejected.
#
#       ppp_cpe is a kernel PPP interface (AF_PPPOX channel + /dev/ppp unit, like pppd)
#       when the kernel supports it. Otherwise it is a TUN device of the same name, and
#       PPPoE session frames are relayed to and from it here (slower, but works on any
#       kernel).
#
#       Discovery and PPP negotiation (LCP, PAP / CHAP-MD5, IPCP, IPv6CP) are handled
#       here: pppd is not used.
import os
import time
import fcntl
import ctypes
import random
import socket
import struct
import hashlib
import ipaddress
import subprocess
from pyroute2 import IPRoute
from scapy.layers.l2 import Ether
from scapy.layers.ppp import PPPoED, PPPoED_Tags, PPPoETag
from netns import CPE_IFNAME, _sysctl

PPP_IFNAME = "ppp_cpe"
IFA_F_NODAD = 0x02

ETH_P_PPPOE_DISC = 0x8863
ETH_P_PPPOE_SESS = 0x8864
BROADCAST = b"\xff" * 6

# Discovery codes and tags
PADI, PADO, PADR, PADS, PADT = 0x09, 0x07, 0x19, 0x65, 0xa7
PADX_NAMES = {PADI: "PADI", PADO: "PADO", PADR: "PADR", PADS: "PADS", PADT: "PADT"}
TAG_SERVICE_NAME = 0x0101
TAG_AC_NAME = 0x0102
TAG_HOST_UNIQ = 0x0103
TAG_RELAY_SESSION_ID = 0x0110
TAG_PPP_MAX_PAYLOAD = 0x0120
TAG_GENERIC_ERROR = 0x0203

# PPP protocols
PPP_IP, PPP_IPV6 = 0x0021, 0x0057
PPP_IPCP, PPP_IPV6CP = 0x8021, 0x8057
PPP_LCP, PPP_PAP, PPP_CHAP = 0xc021, 0xc023, 0xc223
PROTO_NAMES = {PPP_LCP: "LCP", PPP_PAP: "PAP", PPP_CHAP: "CHAP", PPP_IPCP: "IPCP", PPP_IPV6CP: "IPv6CP"}

# Control protocol codes (RFC 1661)
CONF_REQ, CONF_ACK, CONF_NAK, CONF_REJ = 1, 2, 3, 4
TERM_REQ, TERM_ACK, CODE_REJ, PROTO_REJ = 5, 6, 7, 8
ECHO_REQ, ECHO_REP, DISCARD_REQ = 9, 10, 11
CODE_NAMES = {1: "Conf-Req", 2: "Conf-Ack", 3: "Conf-Nak", 4: "Conf-Rej", 5: "Term-Req",
              6: "Term-Ack", 7: "Code-Rej", 8: "Proto-Rej", 9: "Echo-Req", 10: "Echo-Rep", 11: "Discard-Req"}

# Timers
RESTART_TIME = 3        # seconds between Conf-Req / Challenge retransmissions
MAX_CONFIGURE = 10      # retransmissions before giving up
AUTH_TIMEOUT = 30       # seconds to wait for the CPE to authenticate (PAP)
ECHO_INTERVAL = 10      # LCP echo, and how many unanswered before the session is dropped
ECHO_FAILURES = 3

# Our IPv6CP interface identifier: ppp_cpe link-local address is fe80::1
OUR_IID = 1
# Most PPPoE without RFC 4638 allows
PPPOE_MRU = 1492


def eui64(mac):
    # Modified EUI-64 interface identifier (as an int) from a MAC address (bytes)
    b = bytearray(mac[:3] + b"\xff\xfe" + mac[3:])
    b[0] ^= 0x02
    return int.from_bytes(b, "big")


def _mac_str(mac):
    return ":".join(f"{x:02x}" for x in mac)


def _options(data):
    # Parse control protocol options into a list of (type, value)
    out = []
    while len(data) >= 2:
        t, ln = data[0], data[1]
        if ln < 2 or ln > len(data):
            break
        out.append((t, data[2:ln]))
        data = data[ln:]
    return out


def _opt(t, value):
    return bytes([t, len(value) + 2]) + value


#### Link

class CpeLink:
    """Owns eth_cpe: sets it up for IPoE, or runs the PPPoE server on it."""

    def __init__(self, args, gwan):
        self.debug = args.debug
        self.force = args.force_options
        self.upstream = args.upstream
        self.profile = args.profile
        self.pppoe = args.profile.link.pppoe
        self.gwan = gwan
        # IPv4 on the link, from the first method that needs it (native / cgnat)
        self.ipv4 = next((g for g in (w.ipv4_gateway() for w in gwan) if g is not None), None)
        self.ipr = None
        self.mac = None
        self.server = None

    def log(self, msg):
        if self.debug: print(f"[link] {msg}")

    def setup(self):
        """Configure eth_cpe (call inside the namespace)."""
        self.ipr = IPRoute()
        idx = self.ipr.link_lookup(ifname=CPE_IFNAME)[0]
        self.mac = bytes.fromhex(self.ipr.get_links(idx)[0].get_attr("IFLA_ADDRESS").replace(":", ""))
        if self.pppoe is None:
            self._setup_ipoe(idx)
        else:
            # Nothing but PPPoE on the Ethernet link
            _sysctl(f"net/ipv6/conf/{CPE_IFNAME}/disable_ipv6", 1)
            self.server = PPPoEServer(self)
            print(f"PPPoE server on {CPE_IFNAME} (AC-Name '{self.pppoe.ac_name}', auth {self.pppoe.auth}, "
                  f"MRU {self.pppoe.mru}{', RFC 4638' if self.pppoe.rfc4638 else ''}), waiting for a CPE")

    def _setup_ipoe(self, idx):
        # Link-local address from the kernel (EUI-64), without DAD: regenerated by a down / up
        for key, value in (("disable_ipv6", 0), ("addr_gen_mode", 0), ("accept_dad", 0)):
            _sysctl(f"net/ipv6/conf/{CPE_IFNAME}/{key}", value)
        self.ipr.link("set", index=idx, state="down")
        self.ipr.link("set", index=idx, state="up")
        ll = ipaddress.IPv6Address((0xfe80 << 112) | eui64(self.mac))
        onlink = self.upstream.ipv6.onlink
        if onlink is not None:
            addr = onlink.network_address + eui64(self.mac)
            self.ipr.addr("add", index=idx, address=str(addr), prefixlen=onlink.prefixlen, flags=IFA_F_NODAD)
            print(f"{CPE_IFNAME}: {ll}, {addr}/{onlink.prefixlen}")
        else:
            print(f"{CPE_IFNAME}: {ll} (link-local only, no upstream on-link prefix)")
        if self.ipv4 is not None:
            gw, client = self.ipv4
            self.ipr.addr("add", index=idx, address=str(gw.ip), prefixlen=gw.network.prefixlen)
            if client.ip not in gw.network:
                # Gateway out of the client's subnet: reach the client directly
                self.ipr.route("add", dst=f"{client.ip}/32", oif=idx)
                print(f"{CPE_IFNAME}: {gw}, route to client {client.ip}/32")
            else:
                print(f"{CPE_IFNAME}: {gw}")

    def ready(self):
        """Name of the interface to run the DHCP server on, or None if it is not up."""
        if self.pppoe is None:
            return CPE_IFNAME
        s = self.server.session
        return PPP_IFNAME if s is not None and s.ipv6cp.opened else None

    def mtu(self):
        if self.pppoe is None:
            return self.profile.link.mtu
        s = self.server.session
        return s.mtu if s is not None else PPPOE_MRU

    def handlers(self):
        # fd -> callback, for the main loop
        return self.server.handlers() if self.server else {}

    def tick(self, now):
        # Run timers, returns the time of the next one (or None)
        return self.server.tick(now) if self.server else None

    def close(self):
        if self.server:
            self.server.close()


#### PPPoE discovery

class PPPoEServer:
    def __init__(self, link):
        self.link = link
        self.opts = link.pppoe
        self.debug = link.debug
        self.mac = link.mac
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_PPPOE_DISC))
        self.sock.bind((CPE_IFNAME, ETH_P_PPPOE_DISC))
        self.sock.setblocking(False)
        self.session = None

    def log(self, msg):
        if self.debug: print(f"[pppoe] {msg}")

    def handlers(self):
        h = {self.sock.fileno(): self._receive}
        if self.session:
            h.update(self.session.handlers())
        return h

    def tick(self, now):
        if self.session:
            return self.session.tick(now)
        return None

    def close(self):
        if self.session:
            self.session.end("wanbench is exiting")
        self.sock.close()

    def send(self, dst, code, sid, tags):
        pkt = Ether(dst=_mac_str(dst), src=_mac_str(self.mac), type=ETH_P_PPPOE_DISC) / \
            PPPoED(code=code, sessionid=sid) / \
            PPPoED_Tags(tag_list=[PPPoETag(tag_type=t, tag_value=v) for t, v in tags])
        if self.debug:
            print(f"[pppoe] send {PADX_NAMES.get(code, code)}:")
            pkt.show()
        self.sock.send(bytes(pkt))

    def _receive(self):
        try:
            data = self.sock.recv(65535)
        except BlockingIOError:
            return
        pkt = Ether(data)
        if not pkt.haslayer(PPPoED):
            return
        src = bytes.fromhex(pkt.src.replace(":", ""))
        if src == self.mac:
            return
        d = pkt[PPPoED]
        tags = []
        if pkt.haslayer(PPPoED_Tags):
            tags = [(t.tag_type, bytes(t.tag_value)) for t in pkt[PPPoED_Tags].tag_list]
        name = PADX_NAMES.get(d.code, hex(d.code))
        if self.debug:
            print(f"[pppoe] received {name} from {pkt.src}:")
            pkt.show()
        if d.code == PADI:
            self._padi(src, tags)
        elif d.code == PADR:
            self._padr(src, tags)
        elif d.code == PADT:
            s = self.session
            if s is not None and s.peer == src and s.sid == d.sessionid:
                s.end("CPE sent PADT", send_padt=False)

    def _tag(self, tags, t):
        return next((v for tt, v in tags if tt == t), None)

    def _check(self, src, name, tags):
        # Common PADI / PADR checks, returns the reply tags or None to not answer
        s = self.session
        if s is not None:
            if s.peer != src:
                print(f"Ignoring PPPoE {name} from {_mac_str(src)}: already serving {_mac_str(s.peer)}")
                return None
            # The CPE restarted discovery, its old session is dead
            s.end(f"CPE sent {name} again", send_padt=False)
        service = self._tag(tags, TAG_SERVICE_NAME)
        if service is None:
            print(f"Ignoring PPPoE {name} from {_mac_str(src)}: no Service-Name tag")
            return None
        ours = self.opts.service_name.encode()
        if service and ours and service != ours:
            print(f"Ignoring PPPoE {name} from {_mac_str(src)}: Service-Name '{service.decode(errors='replace')}' "
                  f"is not '{self.opts.service_name}'")
            return None
        reply = [(TAG_SERVICE_NAME, service or ours), (TAG_AC_NAME, self.opts.ac_name.encode())]
        for t in (TAG_HOST_UNIQ, TAG_RELAY_SESSION_ID):
            v = self._tag(tags, t)
            if v is not None:
                reply.append((t, v))
        return reply

    def _max_payload(self, tags):
        # RFC 4638: MRU above 1492 if enabled, and the CPE asked for it
        v = self._tag(tags, TAG_PPP_MAX_PAYLOAD)
        if self.opts.rfc4638 and v is not None and len(v) == 2:
            return min(struct.unpack("!H", v)[0], self.opts.mru)
        return None

    def _padi(self, src, tags):
        reply = self._check(src, "PADI", tags)
        if reply is None:
            return
        mp = self._max_payload(tags)
        if mp is not None:
            reply.append((TAG_PPP_MAX_PAYLOAD, struct.pack("!H", mp)))
        print(f"PPPoE PADI from {_mac_str(src)}, sending PADO")
        self.send(src, PADO, 0, reply)

    def _padr(self, src, tags):
        reply = self._check(src, "PADR", tags)
        if reply is None:
            return
        mp = self._max_payload(tags)
        if mp is not None:
            reply.append((TAG_PPP_MAX_PAYLOAD, struct.pack("!H", mp)))
            mru = mp
        else:
            mru = min(self.opts.mru, PPPOE_MRU)
        sid = random.randint(1, 0xfffe)
        try:
            self.session = PPPSession(self, src, sid, mru)
        except Exception as e:
            print(f"Failed to create PPPoE session for {_mac_str(src)}: {e}")
            self.send(src, PADS, 0, reply + [(TAG_GENERIC_ERROR, str(e).encode())])
            return
        print(f"PPPoE PADR from {_mac_str(src)}, session {sid:#06x} (MRU {mru}) on {PPP_IFNAME} "
              f"({self.session.chan.kind})")
        self.send(src, PADS, sid, reply)
        self.session.start()


#### PPP session transports

def _ioc(direction, nr, size):
    return (direction << 30) | (size << 16) | (ord("t") << 8) | nr

PPPIOCGCHAN = _ioc(2, 55, 4)
PPPIOCATTCHAN = _ioc(1, 56, 4)
PPPIOCCONNECT = _ioc(1, 58, 4)
PPPIOCNEWUNIT = _ioc(3, 62, 4)
PPPIOCSNPMODE = _ioc(1, 75, 8)
PPPIOCSMRU = _ioc(1, 82, 4)
NPMODE_PASS = 0
AF_PPPOX = 24
PX_PROTO_OE = 0
TUNSETIFF = 0x400454ca
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000


class KernelChannel:
    """Kernel PPPoE: an AF_PPPOX socket for the session, attached to a /dev/ppp unit (pppN)."""
    kind = "kernel PPP"

    def __init__(self, session):
        self.session = session
        self.sock = self.chan = self.unit = None
        if not os.path.exists("/dev/ppp"):
            subprocess.run(["modprobe", "pppoe"], capture_output=True)
        libc = ctypes.CDLL(None, use_errno=True)
        self.libc = libc
        fd = libc.socket(AF_PPPOX, socket.SOCK_STREAM, PX_PROTO_OE)
        if fd < 0:
            raise OSError(ctypes.get_errno(), "AF_PPPOX socket: " + os.strerror(ctypes.get_errno()))
        self.sock = fd
        try:
            # struct sockaddr_pppox (packed): family, protocol, sid, remote MAC, device
            sa = struct.pack("=HI", AF_PPPOX, PX_PROTO_OE) + struct.pack("!H", session.sid) + \
                session.peer + CPE_IFNAME.encode().ljust(16, b"\0")
            if libc.connect(fd, sa, len(sa)) < 0:
                raise OSError(ctypes.get_errno(), "connect PPPoE session: " + os.strerror(ctypes.get_errno()))
            buf = bytearray(4)
            fcntl.ioctl(fd, PPPIOCGCHAN, buf)
            chindex = struct.unpack("i", buf)[0]
            # Channel: carries LCP and authentication
            self.chan = os.open("/dev/ppp", os.O_RDWR | os.O_NONBLOCK)
            fcntl.ioctl(self.chan, PPPIOCATTCHAN, struct.pack("i", chindex))
            # Unit: the pppN interface, carries the NCPs (and the data, in the kernel)
            self.unit = os.open("/dev/ppp", os.O_RDWR | os.O_NONBLOCK)
            buf = bytearray(struct.pack("i", -1))
            fcntl.ioctl(self.unit, PPPIOCNEWUNIT, buf)
            unit = struct.unpack("i", buf)[0]
            fcntl.ioctl(self.chan, PPPIOCCONNECT, struct.pack("i", unit))
            fcntl.ioctl(self.unit, PPPIOCSMRU, struct.pack("i", session.mru))
            self.ifname = f"ppp{unit}"
        except Exception:
            self.close()
            raise

    def handlers(self):
        return {self.chan: lambda: self._read(self.chan), self.unit: lambda: self._read(self.unit)}

    def _read(self, fd):
        try:
            frame = os.read(fd, 65535)
        except (BlockingIOError, OSError):
            return
        if len(frame) >= 2:
            self.session.receive(struct.unpack("!H", frame[:2])[0], frame[2:])

    def send(self, proto, payload):
        # LCP and authentication go on the channel, NCPs through the unit (like pppd)
        fd = self.chan if proto >= 0xc000 else self.unit
        try:
            os.write(fd, struct.pack("!H", proto) + payload)
        except OSError as e:
            print(f"Failed to send {PROTO_NAMES.get(proto, hex(proto))}: {e}")

    def ncp_up(self, proto):
        # Let the kernel pass this network protocol
        np = PPP_IP if proto == PPP_IPCP else PPP_IPV6
        fcntl.ioctl(self.unit, PPPIOCSNPMODE, struct.pack("ii", np, NPMODE_PASS))

    def close(self):
        for fd in (self.unit, self.chan):
            if fd is not None:
                os.close(fd)
        if self.sock is not None:
            self.libc.close(self.sock)
        self.sock = self.chan = self.unit = None


class TunChannel:
    """Userspace PPPoE: a TUN device, with session frames relayed to and from it here."""
    kind = "TUN, userspace relay"

    def __init__(self, session):
        self.session = session
        self.ifname = PPP_IFNAME
        self.tun = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
        try:
            fcntl.ioctl(self.tun, TUNSETIFF, struct.pack("16sH22x", PPP_IFNAME.encode(), IFF_TUN | IFF_NO_PI))
            self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_PPPOE_SESS))
            self.sock.bind((CPE_IFNAME, ETH_P_PPPOE_SESS))
            self.sock.setblocking(False)
        except Exception:
            os.close(self.tun)
            raise
        self.header = session.peer + session.server.mac + struct.pack("!H", ETH_P_PPPOE_SESS)
        self.pass_proto = set()

    def handlers(self):
        return {self.sock.fileno(): self._from_cpe, self.tun: self._from_tun}

    def _from_cpe(self):
        try:
            frame = self.sock.recv(65535)
        except BlockingIOError:
            return
        s = self.session
        if len(frame) < 22 or frame[6:12] != s.peer:
            return
        ver, code, sid, length = struct.unpack("!BBHH", frame[14:20])
        if ver != 0x11 or code != 0 or sid != s.sid:
            return
        ppp = frame[20:20 + length]
        proto = struct.unpack("!H", ppp[:2])[0]
        if proto in (PPP_IP, PPP_IPV6):
            if proto in self.pass_proto:
                os.write(self.tun, ppp[2:])
        else:
            s.receive(proto, ppp[2:])

    def _from_tun(self):
        try:
            pkt = os.read(self.tun, 65535)
        except BlockingIOError:
            return
        proto = PPP_IPV6 if pkt[0] >> 4 == 6 else PPP_IP
        if proto in self.pass_proto:
            self.send(proto, pkt)

    def send(self, proto, payload):
        s = self.session
        try:
            self.sock.send(self.header + struct.pack("!BBHHH", 0x11, 0, s.sid, len(payload) + 2, proto) + payload)
        except OSError as e:
            print(f"Failed to send PPPoE frame: {e}")

    def ncp_up(self, proto):
        self.pass_proto.add(PPP_IP if proto == PPP_IPCP else PPP_IPV6)

    def close(self):
        if self.tun is not None:
            os.close(self.tun)   # deletes ppp_cpe
            self.sock.close()
            self.tun = None


#### PPP session

class PPPSession:
    def __init__(self, server, peer, sid, mru):
        self.server = server
        self.link = server.link
        self.opts = server.opts
        self.debug = server.debug
        self.peer = peer
        self.sid = sid
        self.mru = mru
        self.mtu = mru
        self.ipr = server.link.ipr
        try:
            self.chan = KernelChannel(self)
        except Exception as e:
            print(f"Kernel PPPoE not available ({e}), using a TUN device for {PPP_IFNAME}")
            self.chan = TunChannel(self)
        self.idx = self._setup_interface()
        self.lcp = LCP(self)
        self.ipcp = IPCP(self) if self.link.ipv4 is not None else None
        self.ipv6cp = IPv6CP(self)
        self.auth = None           # Auth state while authenticating
        self.network = False       # authenticated, NCPs may run
        self.stash = {}            # NCP Conf-Reqs received before authentication
        self.echo_next = None
        self.echo_missed = 0
        self.ended = False
        self.ipcp_rejected = False

    def log(self, msg):
        if self.debug: print(f"[ppp] {msg}")

    def _setup_interface(self):
        idx = self.ipr.link_lookup(ifname=self.chan.ifname)[0]
        if self.chan.ifname != PPP_IFNAME:
            self.ipr.link("set", index=idx, ifname=PPP_IFNAME)
        # Link-local address is set from IPv6CP, not generated
        for key, value in (("addr_gen_mode", 1), ("accept_dad", 0), ("disable_ipv6", 0)):
            _sysctl(f"net/ipv6/conf/{PPP_IFNAME}/{key}", value)
        self.ipr.link("set", index=idx, mtu=self.mtu, state="up")
        return idx

    def handlers(self):
        return self.chan.handlers()

    def start(self):
        self.lcp.start()

    def send(self, proto, payload):
        if self.debug:
            print(f"[ppp] send {PROTO_NAMES.get(proto, hex(proto))} {payload.hex()}")
        self.chan.send(proto, payload)

    def send_cp(self, proto, code, ident, data=b""):
        self.log(f"send {PROTO_NAMES.get(proto, hex(proto))} {CODE_NAMES.get(code, code)} id {ident}")
        self.send(proto, struct.pack("!BBH", code, ident, len(data) + 4) + data)

    def end(self, reason, send_padt=True):
        if self.ended:
            return
        self.ended = True
        print(f"PPPoE session {self.sid:#06x} with {_mac_str(self.peer)} ended: {reason}")
        if self.lcp.opened:
            self.send_cp(PPP_LCP, TERM_REQ, self.lcp.next_id(), reason.encode())
        if send_padt:
            self.server.send(self.peer, PADT, self.sid, [(TAG_GENERIC_ERROR, reason.encode())])
        self.chan.close()
        if self.server.session is self:
            self.server.session = None

    def tick(self, now):
        deadlines = []
        for cp in (self.lcp, self.ipcp, self.ipv6cp):
            if cp is not None and not self.ended:
                d = cp.tick(now)
                if d: deadlines.append(d)
        if self.auth and not self.ended:
            d = self.auth.tick(now)
            if d: deadlines.append(d)
        if self.echo_next and not self.ended:
            if now >= self.echo_next:
                if self.echo_missed >= ECHO_FAILURES:
                    self.end(f"no reply to {ECHO_FAILURES} LCP echo requests")
                    return None
                self.echo_missed += 1
                self.send_cp(PPP_LCP, ECHO_REQ, self.lcp.next_id(), self.lcp.magic)
                self.echo_next = now + ECHO_INTERVAL
            deadlines.append(self.echo_next)
        return min(deadlines) if deadlines else None

    def receive(self, proto, data):
        if self.ended:
            return
        if self.debug:
            print(f"[ppp] received {PROTO_NAMES.get(proto, hex(proto))} {data.hex()}")
        if proto == PPP_LCP:
            self.lcp.receive(data)
        elif proto in (PPP_PAP, PPP_CHAP):
            if self.auth is not None and self.auth.proto == proto:
                self.auth.receive(data)
        elif not self.lcp.opened:
            return   # everything else waits for LCP
        elif proto == PPP_IPV6CP or (proto == PPP_IPCP and self.ipcp is not None):
            if not self.network:
                # Peer started its NCP before authentication finished: handle it afterwards
                if len(data) >= 4 and data[0] == CONF_REQ:
                    self.stash[proto] = data
                return
            (self.ipcp if proto == PPP_IPCP else self.ipv6cp).receive(data)
        else:
            # IPCP when no method uses IPv4, CCP, ...
            if proto == PPP_IPCP and not self.ipcp_rejected:
                print("PPP: rejecting IPCP, no method in the profile uses IPv4 on the link")
                self.ipcp_rejected = True
            self.send_cp(PPP_LCP, PROTO_REJ, self.lcp.next_id(), struct.pack("!H", proto) + data)

    # Phase changes, called by the control protocols

    def lcp_up(self):
        self.mtu = min(self.lcp.peer_mru, self.mru)
        self.ipr.link("set", index=self.idx, mtu=self.mtu)
        print(f"PPP LCP up (MTU {self.mtu})")
        self.echo_next = time.monotonic() + ECHO_INTERVAL
        auth = self.opts.auth
        if auth == "pap":
            self.auth = PAPAuth(self)
        elif auth == "chap":
            self.auth = CHAPAuth(self)
        else:
            self.auth_done()

    def auth_done(self):
        self.auth = None
        self.network = True
        for cp in (self.ipcp, self.ipv6cp):
            if cp is not None:
                cp.start()
        for proto, data in self.stash.items():
            (self.ipcp if proto == PPP_IPCP else self.ipv6cp).receive(data)
        self.stash = {}

    def auth_failed(self, reason):
        self.end(f"authentication failed: {reason}")

    def ipcp_up(self):
        gw, client = self.link.ipv4
        self.chan.ncp_up(PPP_IPCP)
        self.ipr.addr("add", index=self.idx, local=str(gw.ip), address=str(client.ip), prefixlen=32)
        dns = f", dns {self.ipcp.dns}" if self.ipcp.dns_given else ""
        print(f"PPP IPCP up: {gw.ip} <-> {client.ip}{dns}")

    def ipv6cp_up(self):
        self.chan.ncp_up(PPP_IPV6CP)
        local = ipaddress.IPv6Address((0xfe80 << 112) | self.ipv6cp.iid)
        peer = ipaddress.IPv6Address((0xfe80 << 112) | self.ipv6cp.peer_iid)
        self.ipr.addr("add", index=self.idx, address=str(local), prefixlen=64, flags=IFA_F_NODAD)
        onlink = self.link.upstream.ipv6.onlink
        if onlink is not None:
            self.ipr.route("replace", dst=str(onlink), oif=self.idx)
        print(f"PPP IPv6CP up: {local} <-> {peer}")

    def ncp_down(self, cp):
        print(f"PPP {cp.name} down")
        if cp is self.ipv6cp:
            # Interface addresses go with the session, the DHCP server stops (link.ready())
            try:
                self.ipr.flush_addr(index=self.idx, family=socket.AF_INET6)
            except Exception:
                pass


class ControlProtocol:
    """Option negotiation shared by LCP, IPCP and IPv6CP (a simplified RFC 1661 automaton)."""
    proto = None
    name = None

    def __init__(self, session):
        self.s = session
        self.opened = False
        self.ack_rcvd = False
        self.ack_sent = False
        self.req_id = None
        self.retries = 0
        self.next_retry = None
        self._id = random.randint(0, 255)
        self.running = False

    def next_id(self):
        self._id = (self._id + 1) & 0xff
        return self._id

    def start(self):
        self.running = True
        self.send_conf_req()

    def send_conf_req(self):
        self.req_id = self.next_id()
        self.s.send_cp(self.proto, CONF_REQ, self.req_id, self.our_options())
        self.next_retry = time.monotonic() + RESTART_TIME

    def tick(self, now):
        if not self.running or self.ack_rcvd or self.next_retry is None:
            return None
        if now >= self.next_retry:
            self.retries += 1
            if self.retries > MAX_CONFIGURE:
                self.give_up()
                return None
            self.send_conf_req()
        return self.next_retry

    def give_up(self):
        self.running = False
        print(f"PPP {self.name}: no answer from the CPE after {MAX_CONFIGURE} Conf-Reqs")

    def receive(self, data):
        if len(data) < 4:
            return
        code, ident, length = struct.unpack("!BBH", data[:4])
        body = data[4:length]
        self.s.log(f"received {self.name} {CODE_NAMES.get(code, code)} id {ident}")
        if code == CONF_REQ:
            if not self.running:
                self.start()
            elif self.opened:
                # Peer renegotiating
                self.renegotiate()
                if self.s.ended:
                    return
            reply, opts = self.check_peer(_options(body))
            if self.s.debug:
                print(f"[ppp] {self.name} peer options {_options(body)} -> {CODE_NAMES[reply]}")
            self.s.send_cp(self.proto, reply, ident, body if reply == CONF_ACK else opts)
            self.ack_sent = reply == CONF_ACK
            self._check_open()
        elif code == CONF_ACK and ident == self.req_id:
            self.ack_rcvd = True
            self.next_retry = None
            self._check_open()
        elif code in (CONF_NAK, CONF_REJ) and ident == self.req_id:
            (self.on_nak if code == CONF_NAK else self.on_rej)(_options(body))
            if not self.s.ended:
                self.send_conf_req()
        elif code == TERM_REQ:
            self.s.send_cp(self.proto, TERM_ACK, ident)
            self.terminated(body.decode(errors="replace"))
        elif code == TERM_ACK:
            pass
        else:
            self.other(code, ident, body)

    def _check_open(self):
        if self.ack_rcvd and self.ack_sent and not self.opened:
            self.opened = True
            self.up()

    def renegotiate(self):
        self.opened = self.ack_rcvd = self.ack_sent = False
        self.down()
        self.send_conf_req()

    def terminated(self, reason):
        was = self.opened
        self.opened = self.ack_rcvd = self.ack_sent = self.running = False
        if was:
            self.down()

    def other(self, code, ident, body):
        self.s.send_cp(PPP_LCP, CODE_REJ, self.s.lcp.next_id(), struct.pack("!BBH", code, ident, len(body) + 4) + body)

    # Protocol specific
    def our_options(self): return b""
    def check_peer(self, opts): return CONF_ACK, b""
    def on_nak(self, opts): pass
    def on_rej(self, opts): pass
    def up(self): pass
    def down(self): pass


class LCP(ControlProtocol):
    proto = PPP_LCP
    name = "LCP"
    MRU, ACCM, AUTH, MAGIC = 1, 2, 3, 5

    def __init__(self, session):
        super().__init__(session)
        self.magic = os.urandom(4)
        self.peer_mru = 1500
        self.send_mru = True
        self.send_magic = True

    def our_options(self):
        out = b""
        if self.send_mru:
            out += _opt(self.MRU, struct.pack("!H", self.s.mru))
        auth = self.s.opts.auth
        if auth == "pap":
            out += _opt(self.AUTH, struct.pack("!H", PPP_PAP))
        elif auth == "chap":
            out += _opt(self.AUTH, struct.pack("!HB", PPP_CHAP, 5))   # CHAP with MD5
        if self.send_magic:
            out += _opt(self.MAGIC, self.magic)
        return out

    def check_peer(self, opts):
        nak, rej = b"", b""
        for t, v in opts:
            if t == self.MRU and len(v) == 2:
                self.peer_mru = struct.unpack("!H", v)[0]
            elif t == self.ACCM and len(v) == 4:
                pass
            elif t == self.MAGIC and len(v) == 4:
                if v == self.magic:
                    nak += _opt(t, os.urandom(4))
            else:
                # Authentication of us by the CPE, protocol / address field compression
                # (not allowed on PPPoE), and anything else
                rej += _opt(t, v)
        if rej:
            return CONF_REJ, rej
        if nak:
            return CONF_NAK, nak
        return CONF_ACK, b""

    def on_nak(self, opts):
        for t, v in opts:
            if t == self.MRU and len(v) == 2:
                self.s.mru = min(struct.unpack("!H", v)[0], self.s.mru)
            elif t == self.MAGIC:
                self.magic = os.urandom(4)
            elif t == self.AUTH:
                print(f"PPP: CPE does not want {self.s.opts.auth.upper()} authentication (suggests {v.hex()})")

    def on_rej(self, opts):
        for t, v in opts:
            if t == self.MRU:
                self.send_mru = False
            elif t == self.MAGIC:
                self.send_magic = False
            elif t == self.AUTH:
                self.s.end(f"CPE rejected {self.s.opts.auth.upper()} authentication")
                return

    def up(self):
        self.s.lcp_up()

    def renegotiate(self):
        self.s.end("CPE renegotiated LCP")

    def terminated(self, reason):
        super().terminated(reason)
        self.s.end(f"CPE terminated the link ({reason})" if reason else "CPE terminated the link", send_padt=True)

    def give_up(self):
        super().give_up()
        self.s.end("LCP negotiation failed")

    def other(self, code, ident, body):
        if code == ECHO_REQ and self.opened:
            self.s.send_cp(PPP_LCP, ECHO_REP, ident, self.magic + body[4:])
        elif code == ECHO_REP:
            self.s.echo_missed = 0
        elif code == DISCARD_REQ:
            pass
        elif code == PROTO_REJ and len(body) >= 2:
            proto = struct.unpack("!H", body[:2])[0]
            if proto == PPP_IPV6CP:
                print("PPP: CPE rejected IPv6CP, IPv6 will not work on this session")
                self.s.ipv6cp.running = False
            elif proto == PPP_IPCP and self.s.ipcp is not None:
                print("PPP: CPE rejected IPCP, it will not get IPv4 on this session")
                self.s.ipcp.running = False
        elif code == CODE_REJ:
            print(f"PPP: CPE rejected LCP code {body[:1].hex()}")
        else:
            super().other(code, ident, body)


class IPCP(ControlProtocol):
    proto = PPP_IPCP
    name = "IPCP"
    ADDRESS = 3
    DNS1, DNS2 = 129, 131

    def __init__(self, session):
        super().__init__(session)
        self.gw, self.client = session.link.ipv4
        self.dns = session.link.upstream.ipv4.dns
        self.force = session.link.force
        self.send_address = True
        self.dns_hinted = False   # suggested DNS to a client which did not ask (-f), once
        self.dns_given = False

    def our_options(self):
        return _opt(self.ADDRESS, self.gw.ip.packed) if self.send_address else b""

    def check_peer(self, opts):
        want = self.client.ip.packed
        nak, rej, seen, seen_dns = b"", b"", False, False
        for t, v in opts:
            if t == self.ADDRESS and len(v) == 4:
                seen = True
                if v != want:
                    nak += _opt(t, want)
            elif t == self.DNS1 and len(v) == 4 and self.dns is not None:
                seen_dns = True
                if v != self.dns.packed:
                    nak += _opt(t, self.dns.packed)
            else:
                # Secondary DNS (only one is configured), DNS without upstream ipv4.dns,
                # IP compression, NBNS, ...
                rej += _opt(t, v)
        if rej:
            return CONF_REJ, rej
        if not seen:
            nak += _opt(self.ADDRESS, want)   # hint the address to use
        if not seen_dns and self.dns is not None and self.force and not self.dns_hinted:
            # Not requested: suggest it (once, the client may ignore the hint)
            self.dns_hinted = True
            nak += _opt(self.DNS1, self.dns.packed)
        self.dns_given = seen_dns
        if nak:
            return CONF_NAK, nak
        return CONF_ACK, b""

    def on_rej(self, opts):
        if any(t == self.ADDRESS for t, v in opts):
            self.send_address = False

    def up(self):
        self.s.ipcp_up()

    def down(self):
        self.s.ncp_down(self)


class IPv6CP(ControlProtocol):
    proto = PPP_IPV6CP
    name = "IPv6CP"
    IID = 1

    def __init__(self, session):
        super().__init__(session)
        self.iid = OUR_IID
        # Suggested to the CPE if it has no identifier, or the same as ours
        self.peer_iid = eui64(session.peer)

    def our_options(self):
        return _opt(self.IID, self.iid.to_bytes(8, "big"))

    def check_peer(self, opts):
        nak, rej, seen = b"", b"", False
        for t, v in opts:
            if t == self.IID and len(v) == 8:
                seen = True
                iid = int.from_bytes(v, "big")
                if iid == 0 or iid == self.iid:
                    nak += _opt(t, self.peer_iid.to_bytes(8, "big"))
                else:
                    self.peer_iid = iid
            else:
                rej += _opt(t, v)
        if rej:
            return CONF_REJ, rej
        if not seen:
            nak += _opt(self.IID, self.peer_iid.to_bytes(8, "big"))
        if nak:
            return CONF_NAK, nak
        return CONF_ACK, b""

    def on_nak(self, opts):
        for t, v in opts:
            if t == self.IID and len(v) == 8:
                iid = int.from_bytes(v, "big")
                if iid not in (0, self.peer_iid):
                    self.iid = iid

    def up(self):
        self.s.ipv6cp_up()

    def down(self):
        self.s.ncp_down(self)


#### Authentication (we authenticate the CPE)

class PAPAuth:
    proto = PPP_PAP

    def __init__(self, session):
        self.s = session
        self.deadline = time.monotonic() + AUTH_TIMEOUT

    def tick(self, now):
        if now >= self.deadline:
            self.s.auth_failed("no PAP Authenticate-Request from the CPE")
            return None
        return self.deadline

    def receive(self, data):
        if len(data) < 5 or data[0] != 1:
            return
        ident = data[1]
        body = data[4:struct.unpack("!H", data[2:4])[0]]
        ulen = body[0]
        user = body[1:1 + ulen]
        plen = body[1 + ulen] if len(body) > 1 + ulen else 0
        pwd = body[2 + ulen:2 + ulen + plen]
        ok = user == self.s.opts.username.encode() and pwd == self.s.opts.password.encode()
        msg = b"Welcome" if ok else b"Login incorrect"
        self.s.send(PPP_PAP, struct.pack("!BBHB", 2 if ok else 3, ident, len(msg) + 5, len(msg)) + msg)
        user = user.decode(errors="replace")
        if ok:
            print(f"PPP PAP: '{user}' authenticated")
            self.s.auth_done()
        else:
            self.s.auth_failed(f"PAP user '{user}' / password do not match")


class CHAPAuth:
    proto = PPP_CHAP

    def __init__(self, session):
        self.s = session
        self.ident = random.randint(0, 255)
        self.retries = 0
        self.send_challenge()

    def send_challenge(self):
        self.ident = (self.ident + 1) & 0xff
        self.challenge = os.urandom(16)
        name = self.s.opts.ac_name.encode()
        self.s.send(PPP_CHAP, struct.pack("!BBHB", 1, self.ident, 5 + 16 + len(name), 16) + self.challenge + name)
        self.next_retry = time.monotonic() + RESTART_TIME

    def tick(self, now):
        if now >= self.next_retry:
            self.retries += 1
            if self.retries > MAX_CONFIGURE:
                self.s.auth_failed("no CHAP Response from the CPE")
                return None
            self.send_challenge()
        return self.next_retry

    def receive(self, data):
        if len(data) < 5 or data[0] != 2 or data[1] != self.ident:
            return
        body = data[4:struct.unpack("!H", data[2:4])[0]]
        vlen = body[0]
        value, user = body[1:1 + vlen], body[1 + vlen:]
        expect = hashlib.md5(bytes([self.ident]) + self.s.opts.password.encode() + self.challenge).digest()
        ok = user == self.s.opts.username.encode() and value == expect
        msg = b"Welcome" if ok else b"Login incorrect"
        self.s.send(PPP_CHAP, struct.pack("!BBH", 3 if ok else 4, self.ident, len(msg) + 4) + msg)
        user = user.decode(errors="replace")
        if ok:
            print(f"PPP CHAP: '{user}' authenticated")
            self.s.auth_done()
        else:
            self.s.auth_failed(f"CHAP user '{user}' / password do not match")
