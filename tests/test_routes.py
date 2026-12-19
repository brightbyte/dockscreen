import ipaddress

from dockscreen.host import routes

# /proc/net/route on a little-endian host: a default route, the LAN and docker0
ROUTE_TABLE = """\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
"""


def test_the_destinations_of_the_routes_are_read(tmp_path):
    path = tmp_path / "route"
    path.write_text(ROUTE_TABLE)

    assert routes.ipv4_routes(str(path)) == [ipaddress.IPv4Network(n) for n in
                                             ("0.0.0.0/0", "192.168.1.0/24", "172.17.0.0/16")]


def test_an_unreadable_table_has_no_routes(tmp_path):
    assert routes.ipv4_routes(str(tmp_path / "missing")) == []
