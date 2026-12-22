#!/usr/bin/python3
# DHCP server: Router Advertisements, DHCPv6 and DHCPv4 for the CPE
#
# Runs inside the namespace, on eth_cpe (IPoE) or ppp_cpe (PPPoE, no DHCPv4), using
# ordinary sockets bound to that interface. scapy is used to parse and build packets.
#
# - ICMPv6: Router Solicitations (to ff02::2) are answered with a Router Advertisement,
#   and RAs are also sent every RA_INTERVAL seconds, and withdrawn (zero lifetimes) on
#   a clean shutdown. NS / NA are left to the kernel.
# - DHCPv6: serves exactly one client (the first DUID seen), other clients are refused.
#   IA_NA gets a fixed address from the upstream on-link prefix (refused without one),
#   IA_PD gets the upstream delegated prefix. Each method adds its own options.
# - DHCPv4: the whole request is handed to each method in turn, the first reply wins.
import time
import socket
import struct
import ipaddress
from types import SimpleNamespace
from pyroute2 import IPRoute
from scapy.layers.inet6 import (ICMPv6ND_RA, ICMPv6ND_RS, ICMPv6NDOptSrcLLAddr, ICMPv6NDOptMTU,
                                ICMPv6NDOptPrefixInfo, ICMPv6NDOptRDNSS)
from scapy.layers.dhcp import BOOTP, DHCP, DHCPTypes, DHCPOptions
import scapy.layers.dhcp6 as d6
from scapy.layers.dhcp6 import (DHCP6OptClientId, DHCP6OptServerId, DHCP6OptIA_NA, DHCP6OptIA_PD,
                                DHCP6OptIAAddress, DHCP6OptIAPrefix, DHCP6OptStatusCode, DHCP6OptOptReq,
                                DHCP6OptDNSServers, DHCP6OptRapidCommit, DHCP6OptPref, DUID_LL)

# Router Advertisements
RA_INTERVAL = 60
ROUTER_LIFETIME = 1800
PREFIX_VALID = 7200
PREFIX_PREFERRED = 3600
# DHCPv6 lifetimes (addresses and delegated prefix)
DHCP6_T1 = 1800
DHCP6_T2 = 2880
DHCP6_PREFERRED = 3600
DHCP6_VALID = 7200
# Interface identifier of the fixed IA_NA address within the on-link prefix
IA_NA_HOST = 2

ALL_NODES = "ff02::1"
ALL_ROUTERS = "ff02::2"
ALL_DHCP = "ff02::1:2"
ICMP6_FILTER = 1
ND_ROUTER_SOLICIT = 133

# DHCPv6 message types, status codes and options
SOLICIT, ADVERTISE, REQUEST, CONFIRM, RENEW, REBIND, REPLY, RELEASE, DECLINE, RECONFIGURE, INFO_REQUEST = range(1, 12)
MSG_NAMES = {1: "SOLICIT", 2: "ADVERTISE", 3: "REQUEST", 4: "CONFIRM", 5: "RENEW", 6: "REBIND", 7: "REPLY",
             8: "RELEASE", 9: "DECLINE", 10: "RECONFIGURE", 11: "INFORMATION-REQUEST"}
ST_SUCCESS, ST_NOADDRSAVAIL, ST_NOBINDING, ST_NOTONLINK, ST_NOPREFIXAVAIL = 0, 2, 3, 4, 6
OPT_DNS = 23
# Options which identify a method when the client requests them (Option Request Option)
ORO_METHODS = {64: "dslite", 94: "mape", 95: "mapt", 96: "lw4o6"}
ORO_NAMES = {23: "dns", 24: "domain-list", 31: "sntp", 56: "ntp", 82: "sol-max-rt", 83: "inf-max-rt",
             **ORO_METHODS}


def _scope(addr):
    # Strip the %interface from a link-local address
    return addr.split("%")[0]


class Dhcp6Request(SimpleNamespace):
    """A received DHCPv6 message, as passed to wan_type.dhcp6_request().

    Use wants(code) to decide whether to send an option: true if the client requested it,
    or always with -f (force).

    msg: the scapy message, msgtype / msgname, src (link-local address), duid (bytes),
    oro (list of option codes the client requested), ia_na (list of IAIDs),
    ia_pd (list of (IAID, prefix length hint, 0 if none)), na_addrs (addresses in the IA_NAs),
    rapid_commit, force (-f given).
    """

    def wants(self, code):
        return self.force or code in self.oro


class Dhcp4Request(SimpleNamespace):
    """A received DHCPv4 message, as passed to wan_type.dhcp4_request().

    Use wants(code) to decide whether to send an option: true if the client requested it
    (parameter request list), or always with -f (force).

    pkt: the scapy BOOTP packet, msgtype (int, e.g. 1 for DISCOVER) / msgname,
    mac (client hardware address, 'aa:bb:..'), options (dict of scapy option name -> value),
    prl (parameter request list), force (-f given).
    """

    def wants(self, code):
        return self.force or code in self.prl


class dhcp_srv:
    def __new__(cls, args, gwan):
        return super().__new__(cls)

    def __init__(self, args, gwan):
        self.debug = args.debug
        self.force = args.force_options
        self.upstream = args.upstream
        self.gwan = gwan
        self.ifname = None
        self.socks = {}
        self.client = None       # the one DHCPv6 client: SimpleNamespace(duid, src)
        self.pd_route = None     # (prefix, nexthop) installed for the delegated prefix

    def log(self, msg):
        if self.debug: print(msg)

    @property
    def running(self):
        return self.ifname is not None

    #### Start / stop

    def start(self, ifname, mac, mtu, dhcp4):
        """Start serving on ifname (inside the namespace). mac is our Ethernet MAC (bytes)."""
        self.ifname = ifname
        self.idx = socket.if_nametoindex(ifname)
        self.mac = mac
        self.mtu = mtu
        self.ppp = not dhcp4
        self.ipr = IPRoute()
        self.duid = DUID_LL(lladdr=":".join(f"{x:02x}" for x in mac))
        # ICMPv6: Router Solicitations only, RAs sent from here with hop limit 255
        icmp = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
        icmp.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, ifname.encode())
        filt = [0xffffffff] * 8
        filt[ND_ROUTER_SOLICIT >> 5] &= ~(1 << (ND_ROUTER_SOLICIT & 31))
        icmp.setsockopt(socket.IPPROTO_ICMPV6, ICMP6_FILTER, struct.pack("8I", *filt))
        icmp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        icmp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
        icmp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, self.idx)
        icmp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 0)
        self._join(icmp, ALL_ROUTERS)
        self.socks["icmp6"] = icmp
        # DHCPv6
        s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s6.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, ifname.encode())
        s6.bind(("::", 547))
        self._join(s6, ALL_DHCP)
        self.socks["dhcp6"] = s6
        # DHCPv4
        if dhcp4:
            s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s4.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s4.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, ifname.encode())
            s4.bind(("0.0.0.0", 67))
            self.socks["dhcp4"] = s4
        for s in self.socks.values():
            s.setblocking(False)
        print(f"DHCP server on {ifname}: RA every {RA_INTERVAL}s, DHCPv6{', DHCPv4' if dhcp4 else ''}")
        self.next_ra = 0   # send one now

    def _join(self, sock, group):
        mreq = socket.inet_pton(socket.AF_INET6, group) + struct.pack("@I", self.idx)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq)

    def stop(self, withdraw):
        """Stop serving. withdraw sends a final RA with zero lifetimes (if the interface still exists)."""
        if not self.running:
            return
        if withdraw:
            try:
                self.send_ra(ALL_NODES, withdraw=True)
                print(f"Sent RA withdrawal on {self.ifname}")
            except OSError as e:
                print(f"Failed to send RA withdrawal: {e}")
        for s in self.socks.values():
            s.close()
        self.socks = {}
        self.pd_route = None
        self.ipr.close()
        print(f"DHCP server on {self.ifname} stopped")
        self.ifname = None

    #### Main loop hooks

    def handlers(self):
        h = {}
        for name, fn in (("icmp6", self._recv_icmp6), ("dhcp6", self._recv_dhcp6), ("dhcp4", self._recv_dhcp4)):
            if name in self.socks:
                h[self.socks[name].fileno()] = fn
        return h

    def tick(self, now):
        if not self.running:
            return None
        if now >= self.next_ra:
            try:
                self.send_ra(ALL_NODES)
            except OSError as e:
                print(f"Failed to send RA on {self.ifname}: {e}")
            self.next_ra = now + RA_INTERVAL
        return self.next_ra

    #### Router Advertisements

    def build_ra(self, withdraw=False):
        up = self.upstream.ipv6
        lifetime = 0 if withdraw else ROUTER_LIFETIME
        # M: addresses from DHCPv6 (only with an on-link prefix), O: other config (PD, options)
        ra = ICMPv6ND_RA(cksum=0, chlim=64, M=int(up.onlink is not None), O=1, prf=0, routerlifetime=lifetime)
        if not self.ppp:
            ra /= ICMPv6NDOptSrcLLAddr(lladdr=":".join(f"{x:02x}" for x in self.mac))
        ra /= ICMPv6NDOptMTU(mtu=self.mtu)
        if up.onlink is not None:
            ra /= ICMPv6NDOptPrefixInfo(prefixlen=up.onlink.prefixlen, prefix=str(up.onlink.network_address),
                                        L=1, A=int(up.ra_slaac),
                                        validlifetime=0 if withdraw else PREFIX_VALID,
                                        preferredlifetime=0 if withdraw else PREFIX_PREFERRED)
        if up.ra_rdnss is not None:
            ra /= ICMPv6NDOptRDNSS(lifetime=lifetime, dns=[str(up.ra_rdnss)])
        for wan in self.gwan:
            for opt in wan.ra_options(lifetime):
                ra /= opt
        return ra

    def send_ra(self, dst, withdraw=False):
        ra = self.build_ra(withdraw)
        if self.debug:
            print(f"[ra] send to {dst} on {self.ifname}:")
            ra.show()
        self.socks["icmp6"].sendto(bytes(ra), (dst, 0, 0, self.idx))

    def _recv_icmp6(self):
        try:
            data, addr = self.socks["icmp6"].recvfrom(65535)
        except BlockingIOError:
            return
        if not data or data[0] != ND_ROUTER_SOLICIT:
            return
        src = _scope(addr[0])
        rs = ICMPv6ND_RS(data)
        print(f"[ra] Router Solicitation from {src}, sending RA")
        if self.debug:
            rs.show()
        # Unicast to the solicitor, unless it has no address yet
        try:
            self.send_ra(ALL_NODES if src == "::" else src)
        except OSError as e:
            print(f"Failed to send RA to {src}: {e}")

    #### DHCPv6

    def _recv_dhcp6(self):
        try:
            data, addr = self.socks["dhcp6"].recvfrom(65535)
        except BlockingIOError:
            return
        src = _scope(addr[0])
        if not data:
            return
        cls = getattr(d6, d6.dhcp6_cls_by_type.get(data[0], ""), None)
        if cls is None or data[0] in (ADVERTISE, REPLY, RECONFIGURE) or data[0] > INFO_REQUEST:
            self.log(f"[dhcp6] ignoring message type {data[0]} from {src}")
            return
        msg = cls(data)
        req = self._parse_dhcp6(msg, src)
        if req is None:
            return
        reply = self.dhcp6_reply(req)
        if reply is None:
            return
        if self.debug:
            print(f"[dhcp6] {MSG_NAMES[reply.msgtype]} to {src}:")
            reply.show()
        try:
            self.socks["dhcp6"].sendto(bytes(reply), (src, 546, 0, self.idx))
        except OSError as e:
            print(f"Failed to send DHCPv6 reply to {src}: {e}")

    def _parse_dhcp6(self, msg, src):
        req = Dhcp6Request(msg=msg, msgtype=msg.msgtype, msgname=MSG_NAMES[msg.msgtype], src=src,
                           duid=None, client_id=None, server_duid=None, oro=[], ia_na=[], ia_pd=[], na_addrs=[],
                           rapid_commit=False, force=self.force)
        for opt in list(msg.iterpayloads())[1:]:
            # (DHCP6OptServerId is a subclass of DHCP6OptClientId in scapy)
            if isinstance(opt, DHCP6OptServerId):
                req.server_duid = bytes(opt.duid)
            elif isinstance(opt, DHCP6OptClientId):
                req.duid = bytes(opt.duid)
                req.client_id = opt.duid
            elif isinstance(opt, DHCP6OptOptReq):
                req.oro = list(opt.reqopts)
            elif isinstance(opt, DHCP6OptIA_NA):
                req.ia_na.append(opt.iaid)
                req.na_addrs += [o.addr for o in opt.ianaopts if isinstance(o, DHCP6OptIAAddress)]
            elif isinstance(opt, DHCP6OptIA_PD):
                hint = max((o.plen for o in opt.iapdopt if isinstance(o, DHCP6OptIAPrefix)), default=0)
                req.ia_pd.append((opt.iaid, hint))
            elif isinstance(opt, DHCP6OptRapidCommit):
                req.rapid_commit = True
        if self.debug:
            print(f"[dhcp6] {req.msgname} from {src}:")
            msg.show()
        # Summary of what the client asked for (always printed)
        asked = [f"IA_NA(iaid {i})" for i in req.ia_na]
        asked += [f"IA_PD(iaid {i}{f', hint /{h}' if h else ''})" for i, h in req.ia_pd]
        asked += [ORO_NAMES.get(o, str(o)) for o in req.oro]
        print(f"[dhcp6] {req.msgname} from {src}: requested {', '.join(asked) or 'nothing'}")
        if req.duid is None:
            print(f"[dhcp6] ignoring {req.msgname} from {src}: no client identifier")
            return None
        if req.server_duid is not None and req.server_duid != bytes(self.duid):
            self.log(f"[dhcp6] ignoring {req.msgname}: for another server")
            return None
        return req

    def dhcp6_reply(self, req):
        t = req.msgtype
        base_cls = d6.DHCP6_Advertise if (t == SOLICIT and not req.rapid_commit) else d6.DHCP6_Reply
        reply = base_cls(trid=req.msg.trid) / DHCP6OptServerId(duid=self.duid) / \
            DHCP6OptClientId(duid=req.client_id)

        # Exactly one client: the first one seen is served, the rest refused
        if self.client is None and t != INFO_REQUEST:
            self.client = SimpleNamespace(duid=req.duid)
            print(f"[dhcp6] serving client {req.duid.hex()}")
        if self.client is not None and req.duid != self.client.duid:
            msg = f"wanbench serves a single client, already serving {self.client.duid.hex()}"
            print(f"[dhcp6] refusing {req.msgname} from {req.src} (DUID {req.duid.hex()}): {msg}")
            code = ST_NOBINDING if t in (RENEW, REBIND, RELEASE, DECLINE) else ST_NOADDRSAVAIL
            return reply / DHCP6OptStatusCode(statuscode=code, statusmsg=msg)

        returned = []
        if t in (SOLICIT, REQUEST, RENEW, REBIND):
            commit = t != SOLICIT or req.rapid_commit
            for iaid in req.ia_na:
                reply /= self._ia_na(iaid, returned)
            for iaid, hint in req.ia_pd:
                reply /= self._ia_pd(iaid, hint, returned, req.src if commit else None)
        elif t == CONFIRM:
            onlink = self.upstream.ipv6.onlink
            ok = onlink is not None and all(ipaddress.IPv6Address(a) in onlink for a in req.na_addrs)
            returned.append("on-link" if ok else "not on-link")
            reply /= DHCP6OptStatusCode(statuscode=ST_SUCCESS if ok else ST_NOTONLINK)
        elif t == RELEASE:
            self._del_pd_route()
            print(f"[dhcp6] client {req.duid.hex()} released its bindings, the next client to ask will be served")
            self.client = None
            returned.append("released")
            reply /= DHCP6OptStatusCode(statuscode=ST_SUCCESS)
        elif t == DECLINE:
            print(f"[dhcp6] client declined its address (duplicate on its link?)")
            returned.append("declined")
            reply /= DHCP6OptStatusCode(statuscode=ST_SUCCESS)

        if t in (SOLICIT, REQUEST, RENEW, REBIND, INFO_REQUEST):
            # Options from each method, then our own
            for wan in self.gwan:
                opts = wan.dhcp6_request(req)
                if opts:
                    forced = [o.optcode for o in opts if o.optcode not in req.oro]
                    returned.append(wan.name + (f" (not requested: {', '.join(map(str, forced))})" if forced else ""))
                    for o in opts:
                        reply /= o
            dns = self.upstream.ipv6.ra_rdnss
            if dns is not None and req.wants(OPT_DNS):
                reply /= DHCP6OptDNSServers(dnsservers=[str(dns)])
                returned.append(f"dns {dns}" + ("" if OPT_DNS in req.oro else " (not requested)"))
            if t == SOLICIT:
                if req.rapid_commit:
                    reply /= DHCP6OptRapidCommit()
                else:
                    reply /= DHCP6OptPref(prefval=255)
        print(f"[dhcp6] {MSG_NAMES[reply.msgtype]} to {req.src}: returning {', '.join(returned) or 'nothing'}")
        return reply

    def _ia_na(self, iaid, returned):
        onlink = self.upstream.ipv6.onlink
        if onlink is None:
            returned.append("IA_NA refused (no on-link prefix)")
            return DHCP6OptIA_NA(iaid=iaid, T1=0, T2=0, ianaopts=[
                DHCP6OptStatusCode(statuscode=ST_NOADDRSAVAIL, statusmsg="no on-link prefix is configured")])
        addr = onlink.network_address + IA_NA_HOST
        returned.append(f"IA_NA {addr}")
        return DHCP6OptIA_NA(iaid=iaid, T1=DHCP6_T1, T2=DHCP6_T2, ianaopts=[
            DHCP6OptIAAddress(addr=str(addr), preflft=DHCP6_PREFERRED, validlft=DHCP6_VALID)])

    def _ia_pd(self, iaid, hint, returned, nexthop):
        prefix = self.upstream.ipv6.prefix
        if hint and hint < prefix.prefixlen:
            msg = f"requested a /{hint}, only a /{prefix.prefixlen} is available"
            returned.append(f"IA_PD refused ({msg})")
            return DHCP6OptIA_PD(iaid=iaid, T1=0, T2=0, iapdopt=[
                DHCP6OptStatusCode(statuscode=ST_NOPREFIXAVAIL, statusmsg=msg)])
        returned.append(f"IA_PD {prefix}")
        if nexthop is not None:
            self._add_pd_route(prefix, nexthop)
        return DHCP6OptIA_PD(iaid=iaid, T1=DHCP6_T1, T2=DHCP6_T2, iapdopt=[
            DHCP6OptIAPrefix(prefix=str(prefix.network_address), plen=prefix.prefixlen,
                             preflft=DHCP6_PREFERRED, validlft=DHCP6_VALID)])

    def _add_pd_route(self, prefix, nexthop):
        # Route the delegated prefix to the client's link-local address
        if self.pd_route == (prefix, nexthop):
            return
        try:
            self.ipr.route("replace", dst=str(prefix), gateway=nexthop, oif=self.idx)
            self.pd_route = (prefix, nexthop)
            print(f"[dhcp6] route {prefix} via {nexthop} dev {self.ifname}")
        except Exception as e:
            print(f"Failed to add route {prefix} via {nexthop}: {e}")

    def _del_pd_route(self):
        if self.pd_route is None:
            return
        prefix, nexthop = self.pd_route
        try:
            self.ipr.route("del", dst=str(prefix), gateway=nexthop, oif=self.idx)
        except Exception as e:
            print(f"Failed to remove route {prefix}: {e}")
        self.pd_route = None

    #### DHCPv4

    def _recv_dhcp4(self):
        try:
            data, addr = self.socks["dhcp4"].recvfrom(65535)
        except BlockingIOError:
            return
        pkt = BOOTP(data)
        if pkt.op != 1 or not pkt.haslayer(DHCP):
            return
        options = {}
        for o in pkt[DHCP].options:
            if isinstance(o, tuple) and len(o) >= 2:
                options[o[0]] = o[1] if len(o) == 2 else o[1:]
        mtype = options.get("message-type", 0)
        prl = options.get("param_req_list", [])
        if isinstance(prl, int):
            prl = [prl]
        req = Dhcp4Request(pkt=pkt, msgtype=mtype, msgname=DHCPTypes.get(mtype, str(mtype)).upper(),
                           mac=":".join(f"{x:02x}" for x in bytes(pkt.chaddr)[:6]), options=options, prl=list(prl),
                           force=self.force)
        names = [DHCPOptions[c] if isinstance(DHCPOptions.get(c), str) else
                 getattr(DHCPOptions.get(c), "name", str(c)) for c in req.prl]
        print(f"[dhcp4] {req.msgname} from {req.mac}: requested {', '.join(names) or 'nothing'}")
        if self.debug:
            pkt.show()
        for wan in self.gwan:
            reply = wan.dhcp4_request(req)
            if reply is not None:
                break
        else:
            print(f"[dhcp4] no method answers DHCPv4, not replying")
            return
        self._send_dhcp4(req, reply, wan.name)

    def _send_dhcp4(self, req, reply, method):
        opts = {o[0]: o[1] for o in reply[DHCP].options if isinstance(o, tuple)}
        mtype = DHCPTypes.get(opts.get("message-type"), str(opts.get("message-type"))).upper()
        yiaddr = reply.yiaddr
        # RFC 2131 4.1: to ciaddr if the client has one, broadcast if it asked (or for a NAK),
        # otherwise unicast to yiaddr / chaddr (with a neighbour entry, as it cannot answer ARP yet)
        if req.pkt.ciaddr != "0.0.0.0" and mtype != "NAK":
            dst = req.pkt.ciaddr
        elif mtype == "NAK" or int(req.pkt.flags) & 0x8000 or yiaddr == "0.0.0.0":
            dst = "255.255.255.255"
        else:
            dst = yiaddr
            try:
                self.ipr.neigh("replace", dst=yiaddr, lladdr=req.mac, ifindex=self.idx, state=0x02)
            except Exception as e:
                print(f"Failed to add neighbour {yiaddr}: {e}, broadcasting")
                dst = "255.255.255.255"
        detail = ""
        if yiaddr != "0.0.0.0":
            detail = f" {yiaddr}"
            if "subnet_mask" in opts:
                detail += f"/{ipaddress.IPv4Network(f'0.0.0.0/{opts['subnet_mask']}').prefixlen}"
            if "router" in opts:
                detail += f" gw {opts['router']}"
            if "name_server" in opts:
                detail += f" dns {opts['name_server']}"
        print(f"[dhcp4] {mtype}{detail} to {req.mac} ({method}, sent to {dst})")
        if self.debug:
            reply.show()
        try:
            self.socks["dhcp4"].sendto(bytes(reply), (dst, 68))
        except OSError as e:
            print(f"Failed to send DHCPv4 {mtype}: {e}")
