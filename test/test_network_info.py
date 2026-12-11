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


NMCLI_SHOW = """GENERAL.DEVICE:eth0
IP4.ADDRESS[1]:192.168.1.10/24
IP4.ADDRESS[2]:192.168.1.11/24
IP6.ADDRESS[1]:fe80::1/64

GENERAL.DEVICE:wlan0
IP4.ADDRESS[1]:10.0.0.7/8

GENERAL.DEVICE:p2p-dev-wlan0

GENERAL.DEVICE:lo
IP4.ADDRESS[1]:127.0.0.1/8
"""


def test_get_ifaces_rules():
    with patch.object(mod.subprocess, "check_output", return_value=NMCLI_SHOW):
        assert mod.get_ifaces() == {"eth0": "192.168.1.10", "wlan0": "10.0.0.7"}


def test_get_ifaces_nmcli_missing():
    with patch.object(mod.subprocess, "check_output", side_effect=FileNotFoundError):
        assert mod.get_ifaces() == {}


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


def test_get_wifi_unescapes_colon_and_backslash():
    out = "yes:a\\\\b\\:c:50\n"  # terse line: yes:a\\b\:c:50
    with patch.object(mod.subprocess, "check_output", return_value=out):
        assert mod.get_wifi() == ("a\\b:c", 50)


def test_get_wifi_ssid_ending_in_backslash():
    out = "yes:net\\\\:42\n"  # terse line: yes:net\\:42
    with patch.object(mod.subprocess, "check_output", return_value=out):
        assert mod.get_wifi() == ("net\\", 42)


def test_nmcli_timeout_gives_empty_results():
    timeout = mod.subprocess.TimeoutExpired("nmcli", mod.NMCLI_TIMEOUT)
    with patch.object(mod.subprocess, "check_output", side_effect=timeout):
        assert mod.get_ifaces() == {}
        assert mod.get_wifi() == (None, None)


def test_wifi_query_never_rescans_and_has_timeout():
    with patch.object(mod.subprocess, "check_output", return_value="") as run:
        mod.get_wifi()
    assert run.call_args.args[0][-4:] == ["wifi", "list", "--rescan", "no"]
    assert run.call_args.kwargs["timeout"] == 5
