from pyroute2 import IPRoute
import ipaddress

ipr_glob = IPRoute()

# Route creation class
# Create a route (string) to destination oif (string)
# Automatically clean up on deletion
class route:
    def __init__(self, route:str,oif:str, ipr=None):
        self.route = ipaddress.ip_network(route)
        self.active = True
        if ipr is None: self.ipr = ipr_glob
        else: self.ipr = ipr
        try:
            self.ipr.route("add", dst=str(self.route), oif=ipr.link_lookup(ifname=oif)[0])            
        except Exception as e:
            print(f"Failed to add route to {self.route} dev {oif}: {e}")
            self.active = False

    def __del__(self):
        if self.active:
            try:
                self.ipr.route("del", dst=str(self.route))
            except Exception as e:
                print(f"Failed to remove route to {self.route}: {e}")


# Address creation class
# Add an address (string) on the output interface (String)
# In CIDR notation
# Implicitly adds on-link route
# Automatically clean up on deletion
class addr:
    def __init__(self, addr: str,oif:str, ipr:None):
        self.addr = ipaddress.ip_interface(addr)
        self.oif = oif
        self.active = True
        if ipr is None: self.ipr = ipr_glob
        else: self.ipr = ipr
        try:
            self.ipr.addr("add",address=str(self.addr), index=ipr.link_lookup(ifname=oif)[0])            
        except Exception as e:
            print(f"Failed to add address {str(self.addr)} dev {oif}: {e}")
            self.active = False

    def __del__(self):
        if self.active:
            try:
                self.ipr.addr("del",address=str(self.addr),index=ipr.link_lookup(ifname=self.oif)[0])
            except Exception as e:
                print(f"Failed to remove address {str(self.addr)}: {e}")


# Virtual class for each wan type (method)
# The link (pppoe.py) and DHCP server (dhcp.py) call these hooks on every method in the profile
class wan_type:
    # Method name, as used in the profile
    name = "?"

    def __init__(self):
        pass

    def setup(self):
        """Set up the method's data path (called inside the namespace, after the link)."""
        pass

    def handlers(self):
        """fd (or socket) -> callback, for the main loop to call when it is readable."""
        return {}

    def ipv4_gateway(self):
        """IPv4 addressing this method needs on the link to the CPE, or None.

        Returns (gateway, client): gateway is an ip_interface for our side, client the
        ip_interface given to the CPE. Used for the IPoE gateway address, and for IPCP.
        """
        return None

    def dhcp4_request(self, req):
        """Process a DHCPv4 request (see dhcp.Dhcp4Request).

        Returns the complete reply (scapy BOOTP / DHCP), or None to not reply at all.
        """
        return None

    def dhcp6_request(self, req):
        """Process a DHCPv6 request (see dhcp.Dhcp6Request).

        Returns a list of DHCPv6 options (scapy) for this method to add to the reply.
        IA_NA, IA_PD and DNS are handled by the DHCP server itself.
        """
        return []

    def ra_options(self, lifetime):
        """List of ICMPv6 ND options (scapy) for this method to add to Router Advertisements.

        lifetime is the router lifetime in seconds (0 when withdrawing on shutdown).
        """
        return []

    def close(self):
        """Stop anything the method started (called inside the namespace, before it is removed)."""
        pass

    def __del__(self):
        pass
