# Run modes and permissions
<!-- agent-hint
covers: user mode, admin mode, load rules, the polkit rule and the entry points
source: ovos_PHAL_plugin_network_manager/__init__.py, pyproject.toml
generated: no
verify: python3 docs/check_examples.py
see: bus-messages.md
-->

This page shows how to select the user that runs the plugin.
The `ovos_PHAL` service runs it as a normal user.
The `ovos_PHAL_admin` service runs it as root.

## User mode

User mode is the default.
Start `ovos_PHAL`, and the service loads the plugin when `nmcli` is on the `PATH`.
The configuration needs no key for the plugin.

To stop `ovos_PHAL` from loading the plugin, use this block:

```json
{
  "PHAL": {
    "ovos-PHAL-plugin-network-manager": {"enabled": false}
  }
}
```

### Permissions in user mode

The user of the service must have the right to change NetworkManager settings.
A polkit rule can give this right.
The [raspOVOS image holds such a rule](https://github.com/OpenVoiceOS/raspOVOS/blob/dev/overlays/base/etc/polkit-1/rules.d/50-org.freedesktop.NetworkManager.rules):

```javascript
polkit.addRule(function(action, subject) {
    if (action.id.indexOf("org.freedesktop.NetworkManager.") == 0 && subject.isInGroup("network")) {
        return polkit.Result.YES;
    }
    });
```

The rule gives each NetworkManager action to the members of the group `network`.
Save the rule in `/etc/polkit-1/rules.d/50-org.freedesktop.NetworkManager.rules`.
Make sure that the group `network` exists and that the service user is a member.

## Admin mode

1. Add this block to `/etc/mycroft/mycroft.conf`:

   ```json
   {
     "PHAL": {
       "admin": {
         "ovos-PHAL-plugin-network-manager": {"enabled": true}
       }
     }
   }
   ```

2. Remove any `ovos-PHAL-plugin-network-manager` key that sits directly in the `PHAL` section.
3. Install the plugin in the environment of the root service.
4. Start `ovos_PHAL_admin` as root.

The root service does not read the configuration file of your user.
Put the block in the system file.

## How the services decide

```mermaid
flowchart TD
    subgraph user["ovos_PHAL (normal user)"]
        U1{"Plugin key in PHAL.admin?"} -- yes --> US["skip"]
        U1 -- no --> U2{"PHAL key has enabled: false?"}
        U2 -- yes --> US
        U2 -- no --> U3{"nmcli on PATH?"}
        U3 -- no --> US
        U3 -- yes --> UL["load"]
    end
    subgraph admin["ovos_PHAL_admin (root)"]
        A1{"Plugin key directly in PHAL?"} -- yes --> AS["skip"]
        A1 -- no --> A2{"PHAL.admin key has enabled: true?"}
        A2 -- no --> AS
        A2 -- yes --> A3{"nmcli on PATH?"}
        A3 -- no --> AS
        A3 -- yes --> AL["load"]
    end
```

Two results follow from these rules:

- A plugin key in `PHAL.admin` stops `ovos_PHAL` from loading the plugin, also when `enabled` is `false`.
- A plugin key directly in `PHAL` stops `ovos_PHAL_admin` from loading the plugin, also when the key is empty.

## Access to the message bus

The plugin does not check the sender of a message.
Each client of the message bus can send the requests, in both modes.
Keep the message bus closed to networks that you do not trust.
The [security section of the PHAL manual page](https://openvoiceos.github.io/beta-technical-manual/phal/) tells more about admin plugins.

## Entry points

The package registers one name, `ovos-PHAL-plugin-network-manager`, in two groups:

| Group | Class | Service |
| :--- | :--- | :--- |
| `opm.phal` | `NetworkManagerPlugin` | `ovos_PHAL` |
| `opm.phal.admin` | `NetworkManagerAdminPlugin` | `ovos_PHAL_admin` |

---
[Home](index.md) · [Next →](bus-messages.md)
