import pytest
from fakes import project_of

from dockscreen.policy import portforwarder
from dockscreen.policy.portforwarder import Forwarders, Route
from dockscreen.policy.ports import PortMapping


def project(**services):
    """Hardened project p with the internal networks front and back, and the services given."""
    return project_of({"name": "p", "services": services,
                       "networks": {"front": {"name": "p_front", "internal": True},
                                    "back": {"name": "p_back", "internal": True},
                                    "outside": {"name": "p_outside"}}})


def port(target, published=None, protocol="tcp"):
    """A ports entry as compose resolves it."""
    return {"mode": "ingress", "target": target, "published": published, "protocol": protocol}


def test_tcp_ports_with_a_host_port_go_through_the_forwarder_of_the_services_first_network_made_internal():
    found = portforwarder.forwarders(project(
        web={"networks": {"front": None, "back": None},
             "ports": [port(80, "8080"), port(53, "5353", "udp"), port(9000)]},
        api={"networks": {"back": None}, "ports": [port(80, "8081")]},
    ), made_internal=["back", "front"])

    assert found.routes == (Route("front", PortMapping("web", 80, 8080, None, "tcp")),
                            Route("back", PortMapping("api", 80, 8081, None, "tcp")))
    assert found.network_keys == ["back", "front"]


@pytest.mark.parametrize("networks, made_internal", [
    ({"front": None}, []),                     # the project declared it internal itself
    ({"front": None, "outside": None}, ["front"]),  # docker publishes the ports through outside
    (None, ["front"]),                         # network_mode: no networks
])
def test_services_with_another_way_out_or_none_made_internal_get_no_forwarder(networks, made_internal):
    web = {"ports": [port(80, "8080")], **({"networks": networks} if networks else {"network_mode": "none"})}

    assert portforwarder.forwarders(project(web=web), made_internal).routes == ()


def test_the_forwarder_listens_on_the_host_port_and_docker_publishes_it_on_its_address_or_loopback():
    routes = [Route("front", PortMapping("web", 80, 8080, "127.0.0.1", "tcp")),
              Route("front", PortMapping("api", 80, 8081, None, "tcp"))]

    service = portforwarder.forwarder_service("front", routes)
    config = portforwarder.haproxy_config(routes)

    assert [p["published"] for p in service["ports"]] == ["8080", "8081"]
    assert [p["host_ip"] for p in service["ports"]] == ["127.0.0.1", "127.0.0.1"]

    allowed = portforwarder.forwarder_service("front", [Route("front", PortMapping("web", 80, 8080,
                                                                                   "192.168.1.5", "tcp"))])
    assert allowed["ports"][0]["host_ip"] == "192.168.1.5"  # where publish_addresses allows it
    assert service["cap_drop"] == ["ALL"] and "user" not in service  # the image's unprivileged user
    assert "bind :8080\n    server web web:80\n" in config
    assert "bind :8081\n    server api api:80\n" in config


def test_applying_the_forwarders_moves_the_ports_from_the_services_to_the_forwarders():
    original = project(web={"networks": {"front": None},
                            "ports": [port(80, "8080"), port(53, "5353", "udp")]})
    forwarders = Forwarders((Route("front", PortMapping("web", 80, 8080, None, "tcp")),))

    definition = forwarders.apply_to(original).definition

    assert definition["services"]["web"]["ports"] == [port(53, "5353", "udp")]
    assert definition["services"]["dockscreen-forwarder-front"]["ports"][0]["published"] == "8080"
    assert definition["networks"]["dockscreen-inbound-front"] is None
    assert "listen port-8080" in definition["configs"]["dockscreen-forwarder-front"]["content"]
    assert original.definition["services"]["web"]["ports"][0]["target"] == 80  # unchanged


def test_no_forwarders_change_nothing_and_say_nothing():
    original = project(web={"networks": {"front": None}})

    assert Forwarders().apply_to(original).definition == original.definition
    assert Forwarders().notices() == []
