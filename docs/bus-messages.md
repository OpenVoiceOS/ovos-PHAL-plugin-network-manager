# Bus messages
<!-- agent-hint
covers: each request and reply, the nmcli commands, the limits and HiveMind use
source: ovos_PHAL_plugin_network_manager/__init__.py
generated: no
verify: python3 docs/check_examples.py
see: run-modes.md
-->

This page lists each message that the plugin reads and sends, and the `nmcli` command behind each request.

## Example

This program connects the device to a Wi-Fi network and waits for the result.

```python
from ovos_bus_client import MessageBusClient
from ovos_bus_client.message import Message

bus = MessageBusClient()
bus.run_in_thread()
response = bus.wait_for_response(
    Message("ovos.phal.nm.connect",
            {"connection_name": "HomeNet", "password": "your password"}),
    reply_type=["ovos.phal.nm.connection.successful",
                "ovos.phal.nm.connection.failure"],
    timeout=90)
if response is not None:
    print(response.msg_type, response.data)
bus.close()
```

## Requests

| Request | Request data | Replies |
| :--- | :--- | :--- |
| `ovos.phal.nm.scan` | none | `ovos.phal.nm.scan.complete` |
| `ovos.phal.nm.connect` | `connection_name`, `password`, `security_type` | `ovos.phal.nm.connection.successful`, `ovos.phal.nm.connection.failure` |
| `ovos.phal.nm.connect.open.network` | `connection_name` | `ovos.phal.nm.connection.successful`, `ovos.phal.nm.connection.failure` |
| `ovos.phal.nm.reconnect` | `connection_name` | `ovos.phal.nm.connection.successful`, `ovos.phal.nm.connection.failure` |
| `ovos.phal.nm.disconnect` | `connection_name` | `ovos.phal.nm.disconnection.successful`, `ovos.phal.nm.disconnection.failure` |
| `ovos.phal.nm.forget` | `connection_name` | `ovos.phal.nm.forget.successful`, `ovos.phal.nm.forget.failure` |
| `ovos.phal.nm.get.connected` | none | `ovos.phal.nm.is.connected`, `ovos.phal.nm.is.not.connected` |
| `ovos.phal.nm.get.info` | none | `ovos.phal.nm.get.info.response` |

## Replies

| Reply | Data |
| :--- | :--- |
| `ovos.phal.nm.scan.complete` | `networks` |
| `ovos.phal.nm.connection.successful` | `connection_name` |
| `ovos.phal.nm.connection.failure` | `errorCode`, `errorMessage` |
| `ovos.phal.nm.disconnection.successful` | `connection_name` |
| `ovos.phal.nm.disconnection.failure` | none |
| `ovos.phal.nm.forget.successful` | `connection_name` |
| `ovos.phal.nm.forget.failure` | none |
| `ovos.phal.nm.is.connected` | `connection_name` |
| `ovos.phal.nm.is.not.connected` | none |
| `ovos.phal.nm.get.info.response` | `interfaces`, `ssid`, `signal` |

## nmcli commands

| Request | Command |
| :--- | :--- |
| `ovos.phal.nm.scan` | `nmcli dev wifi rescan`<br>`nmcli --terse --fields SSID,SECURITY device wifi list` |
| `ovos.phal.nm.connect` | `nmcli device wifi connect NAME password PASSWORD` |
| `ovos.phal.nm.connect.open.network` | `nmcli device wifi connect NAME` |
| `ovos.phal.nm.reconnect` | `nmcli connection up NAME` |
| `ovos.phal.nm.disconnect` | `nmcli connection down NAME` |
| `ovos.phal.nm.forget` | `nmcli connection delete NAME` |
| `ovos.phal.nm.get.connected` | `nmcli connection show --active` |
| `ovos.phal.nm.get.info` | `nmcli --terse --fields active,ssid,signal device wifi list --rescan no`<br>`nmcli --terse --fields GENERAL.DEVICE,IP4.ADDRESS device show` |

## How each request behaves

### Scan

`networks` is a list of entries with the keys `ssid` and `security`.
The list has one entry for each line that `nmcli` prints, and the plugin does not remove duplicate names.
The plugin starts a rescan and does not wait for it to end.
Thus the list can be older than the request.
The plugin splits each line at `:`.
A network name that holds `:` or `\` gives a wrong entry.

### Connect, reconnect, disconnect and forget

`NAME` is the value of `connection_name`.
When `connection_name` is empty or absent, the requests `connect`, `connect.open.network`, `disconnect` and `forget` send no reply.
The plugin writes an error to the log.
The `reconnect` request does not do this check.

For a network with no password, send `ovos.phal.nm.connect.open.network`.
The `connect` request adds the `password` value to the `nmcli` command, also when `security_type` is `open`.
An absent `password` key gives an empty password.

The plugin does not watch a connection and does not reconnect it by itself.
[Issue #14](https://github.com/OpenVoiceOS/ovos-PHAL-plugin-network-manager/issues/14) reports a Wi-Fi connection that does not come back.

The `ovos.phal.nm.connection.failure` reply of `connect` holds one of two errors:

| errorCode | errorMessage | Cause |
| :--- | :--- | :--- |
| `0` | `Password Required` | `password` is `null` and `security_type` is not `open`. |
| `1` | `Connection Failed` | The `nmcli` output does not report success. |

When `password` is `null` and `security_type` is `open`, the `connect` request raises an error in the plugin and sends no reply.
Leave out the `password` key, or send `ovos.phal.nm.connect.open.network`.

The requests `connect.open.network` and `reconnect` send only error code `1`.

When the first line of the standard output of a failed `connect` holds `(7)` or `(10)`, the plugin deletes the connection.
It then sends a `forget` reply before the failure reply.

### Success detection

For `connect`, `connect.open.network`, `reconnect`, `disconnect` and `forget`, the plugin reads the first line that `nmcli` prints.
It looks for `successfully activated`, `successfully deactivated` or `successfully deleted`.
These are English phrases, and the plugin does not set the language of `nmcli`.
On a system with another language, a reply can report a failure for a request that worked.

### Get the connected network

`connection_name` is the first word of the first row that `nmcli connection show --active` prints.
The plugin does not filter the rows by connection type.
A name with a space is cut at the first space.
When the command prints nothing, the plugin sends `ovos.phal.nm.is.not.connected`.

### Get the network information

| Key | Value |
| :--- | :--- |
| `interfaces` | A map from each device name to its first IPv4 address. |
| `ssid` | The name of the active Wi-Fi network, or `null`. |
| `signal` | The signal strength of that network in percent, or `null`. |

The map does not hold the loopback device `lo` or a device without an IPv4 address.
The plugin does not start a Wi-Fi rescan for this request.
Each of the two `nmcli` commands has a time limit of 5 seconds.
When a command fails or passes the limit, `interfaces` is empty, or `ssid` and `signal` are `null`.
The other requests set no time limit.

## Session context

The `ovos.phal.nm.get.info.response` message keeps the context of its request.
A client can thus match the reply to its session.
The other replies are messages with no context from the request.

## HiveMind satellites

A [HiveMind voice satellite](https://github.com/JarbasHiveMind/HiveMind-voice-sat) starts ovos-PHAL on its HiveMind connection when ovos-PHAL is installed.
A skill on the server can then read the network information of the satellite with `ovos.phal.nm.get.info`.

The `destination` in the context of the request must hold the peer ID of the satellite.
The server does not deliver a request without it to the satellite.
The `source` in that context must not be the peer ID of a connected client.
When a PHAL service on the server loads the plugin, that service also answers the request.

The server must allow the satellite to send the response.
Run this command on the server, with the node ID of the satellite:

```bash
hivemind-core allow-msg ovos.phal.nm.get.info.response NODE_ID
```

---
[← Prev](run-modes.md) · [Home](index.md)
