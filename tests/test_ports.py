import pytest
from fakes import project_of, texts

from dockscreen.policy import ports
from dockscreen.policy.ports import PortMapping


def project(networks=None, **services):
    """Hardened project p, whose services are on its internal network default."""
    return project_of({"name": "p",
                       "services": {name: {"networks": {"default": None}, **service}
                                    for name, service in services.items()},
                       "networks": networks if networks is not None else {"default": {"name": "p_default",
                                                                                      "internal": True}}})


WEB_PORTS = [{"mode": "ingress", "target": 80, "published": "8080", "protocol": "tcp"},
             {"mode": "ingress", "target": 53, "protocol": "udp", "host_ip": "0.0.0.0"}]


def test_the_ports_the_services_publish_are_read_as_compose_resolves_them():
    definition = project(web={"ports": WEB_PORTS}, db={"ports": [{"target": 5432, "published": "5432"}]})

    assert ports.published_ports(definition) == [
        PortMapping("web", 80, 8080, None, "tcp"), PortMapping("web", 53, None, "0.0.0.0", "udp"),
        PortMapping("db", 5432, 5432, None, "tcp")]
    assert ports.published_ports(definition, ["db"]) == [PortMapping("db", 5432, 5432, None, "tcp")]
    assert [str(m) for m in ports.published_ports(definition, ["web"])] == ["8080:80", "53/udp"]


def test_a_port_that_is_not_a_single_number_is_an_error():
    definition = project(web={"ports": [{"target": 80, "published": "8080-8081"}]})

    with pytest.raises(ValueError, match="service web: port 8080-8081:80 is not a single port"):
        ports.published_ports(definition)


def test_ports_on_internal_networks_only_are_reported_as_not_published():
    networks = {"default": {"name": "p_default", "internal": True}, "outside": {"name": "p_outside"},
                "shared": {"name": "shared", "external": True}}
    definition = project(networks, web={"ports": WEB_PORTS},
                         proxy={"networks": {"default": None, "outside": None}, "ports": WEB_PORTS},
                         joined={"networks": {"shared": None}, "ports": WEB_PORTS},
                         db={})

    notices = ports.unpublished_notices(definition)

    assert texts(notices) == [("service web: ports 8080:80, 53/udp not published: its networks are "
                               "internal; `docker compose forward` forwards them")]
    assert notices[0].help == ("`docker compose list-ports` says where they are reached; to publish them, "
                               'pass --allow-bridge for this run, or add "bridge" to network_modes in the '
                               "project's section of the config file")
