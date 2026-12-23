# Network Manager PHAL plugin
<!-- agent-hint
covers: what the plugin does, install, configuration and one bus example
source: ovos_PHAL_plugin_network_manager/__init__.py, pyproject.toml
generated: no
verify: python3 docs/check_examples.py
see: docs/index.md
-->

This [OpenVoiceOS](https://github.com/OpenVoiceOS) PHAL plugin connects the message bus to NetworkManager.
A client on the bus can scan for Wi-Fi networks, connect, disconnect and forget a network.
The client can also read the IP addresses and the Wi-Fi network of the device.
The plugin runs `nmcli` for each request.

## Requirements

- NetworkManager, with the `nmcli` command on the `PATH` of the service that loads the plugin.
  Without `nmcli`, the service does not load the plugin.
- [ovos-PHAL](https://github.com/OpenVoiceOS/ovos-PHAL), the service that loads PHAL plugins.

## Install

```bash
uv pip install --prerelease=allow ovos-PHAL-plugin-network-manager
```

The command allows prereleases because the stable release does not answer `ovos.phal.nm.get.info`.
The stable release also does not accept `ovos-bus-client` 2 or `ovos-plugin-manager` 3.

Install the package in the environment of the PHAL service, then restart the service.

## Configuration

With no configuration, the `ovos_PHAL` service loads the plugin and runs it as the service user.
To run the plugin as root, enable it in the `PHAL.admin` section.
The `ovos_PHAL_admin` service then loads it.
Put this block in `/etc/mycroft/mycroft.conf`, which the two services read:

```json
{
  "PHAL": {
    "admin": {
      "ovos-PHAL-plugin-network-manager": {"enabled": true}
    }
  }
}
```

| Key | Default | Effect |
| :--- | :--- | :--- |
| `PHAL.ovos-PHAL-plugin-network-manager.enabled` | not set | `false` stops `ovos_PHAL` from loading the plugin. |
| `PHAL.admin.ovos-PHAL-plugin-network-manager.enabled` | not set | `true` lets `ovos_PHAL_admin` load the plugin. |

The plugin reads no other key.
[Run modes and permissions](docs/run-modes.md) gives the full rules and the permission setup for user mode.

## Example

This program asks for the network information of the device.
Run it where the OVOS message bus is available.

```python
from ovos_bus_client import MessageBusClient
from ovos_bus_client.message import Message

bus = MessageBusClient()
bus.run_in_thread()
response = bus.wait_for_response(Message("ovos.phal.nm.get.info"), timeout=15)
if response is not None:
    print(response.data)
bus.close()
```

The response holds three keys.
The test suite uses data of this shape:

```python
{"interfaces": {"eth0": "192.168.1.10", "wlan0": "10.0.0.7"}, "ssid": "HomeNet", "signal": 71}
```

## Documentation

| Page | What you get there |
| :--- | :--- |
| [Run modes and permissions](docs/run-modes.md) | User mode, admin mode, the polkit rule and the entry points |
| [Bus messages](docs/bus-messages.md) | Each request, each reply, the `nmcli` commands, the limits and HiveMind use |
| [PHAL in the OVOS technical manual](https://openvoiceos.github.io/beta-technical-manual/phal/) | How the PHAL services find and load plugins |

## Related projects

- [ovos-PHAL-plugin-connectivity-events](https://github.com/OpenVoiceOS/ovos-PHAL-plugin-connectivity-events): reports connectivity changes on the message bus.

## Credits

The package metadata names Aiix as the author.

## License

[Apache-2.0](LICENSE)
