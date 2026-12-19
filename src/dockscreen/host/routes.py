"""This module provides a function for reading the destinations of this host's IPv4 routes."""

import ipaddress
import socket
import struct
from ipaddress import IPv4Network

ROUTE_FILE = "/proc/net/route"


def ipv4_routes(path: str = ROUTE_FILE) -> list[IPv4Network]:
    """Returns the destinations of the IPv4 routes in the main routing table of this host's network
    namespace, the default route included. Empty if the table cannot be read, as on a host without /proc.

    Parameters:
    - path: the kernel's route table, in the format of /proc/net/route
    """
    try:
        with open(path) as f:
            lines = f.read().splitlines()[1:]
    except OSError:
        return []
    routes = []
    for line in lines:
        fields = line.split()
        if len(fields) >= 8:
            # the kernel writes addresses as hex in host byte order
            destination, mask = (socket.inet_ntoa(struct.pack("=I", int(field, 16)))
                                 for field in (fields[1], fields[7]))
            routes.append(ipaddress.IPv4Network(f"{destination}/{mask}", strict=False))
    return routes
