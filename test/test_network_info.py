from unittest.mock import patch

import pytest
from ovos_bus_client import Message
from ovos_utils.fakebus import FakeBus

import ovos_PHAL_plugin_network_manager as mod
from ovos_PHAL_plugin_network_manager import NetworkManagerPlugin


def _ask(ifaces, wifi):
    bus = FakeBus()
    responses = []
    bus.on("ovos.phal.nm.get.info.response", responses.append)
    with patch.object(mod, "get_ifaces", return_value=ifaces), \
            patch.object(mod, "get_wifi", return_value=wifi):
        NetworkManagerPlugin(bus=bus, config={})
        bus.emit(Message("ovos.phal.nm.get.info", context={"session": {"session_id": "s1"}}))
    assert len(responses) == 1
    return responses[0]


def test_round_trip_payload():
    response = _ask({"eth0": "192.168.1.10", "wlan0": "10.0.0.7"}, ("HomeNet", 71))
    assert response.data == {
        "interfaces": {"eth0": "192.168.1.10", "wlan0": "10.0.0.7"},
        "ssid": "HomeNet",
        "signal": 71,
    }
    assert response.context["session"]["session_id"] == "s1"


def test_no_wifi_gives_null():
    response = _ask({"eth0": "192.168.1.10"}, (None, None))
    assert response.data == {"interfaces": {"eth0": "192.168.1.10"}, "ssid": None, "signal": None}


class _Ip:
    def __init__(self, ip, v4=True):
        self.ip, self.is_IPv4 = ip, v4


class _Adapter:
    def __init__(self, name, ips):
        self.name = self.nice_name = name
        self.ips = ips


def test_get_ifaces_rules():
    adapters = [
        _Adapter("lo", [_Ip("127.0.0.1")]),
        _Adapter("eth0", [_Ip("fe80::1", False), _Ip("192.168.1.10"), _Ip("192.168.1.11")]),
        _Adapter("down0", []),
        _Adapter("v6only", [_Ip("fe80::2", False)]),
    ]
    with patch.object(mod, "get_adapters", return_value=adapters):
        assert mod.get_ifaces() == {"eth0": "192.168.1.10"}


def test_get_wifi_picks_active_row():
    out = "no:Other:20\nyes:Cafe\\: Free:64\n"
    with patch.object(mod.subprocess, "check_output", return_value=out):
        assert mod.get_wifi() == ("Cafe: Free", 64)


def test_get_wifi_no_active_row():
    with patch.object(mod.subprocess, "check_output", return_value="no:Other:20\n"):
        assert mod.get_wifi() == (None, None)


def test_get_wifi_nmcli_missing():
    with patch.object(mod.subprocess, "check_output", side_effect=FileNotFoundError):
        assert mod.get_wifi() == (None, None)
