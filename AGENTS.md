# AGENTS.md

This is an OVOS PHAL plugin that drives NetworkManager through `nmcli`.
It takes requests from the message bus and sends replies on it.

## Map

| Path | Content |
| :--- | :--- |
| `ovos_PHAL_plugin_network_manager/__init__.py` | The bus handlers, the two plugin classes and their validators |
| `ovos_PHAL_plugin_network_manager/version.py` | The version block that the release workflows update |
| `test/test_network_info.py` | Tests of the `get.info` request and of its `nmcli` parsers |
| `pyproject.toml` | Package metadata and the `opm.phal` and `opm.phal.admin` entry points |
| `docs/` | User documentation and `check_examples.py` |
| `.github/workflows/` | Calls to the reusable workflows of `OpenVoiceOS/gh-automations` |

## Setup and tests

`build-tests.yml` installs the package with the `test` extra and runs `pytest test`.
The workflow file holds the list of Python versions.

```bash
uv venv
uv pip install --python .venv/bin/python --prerelease=allow -e '.[test]'
.venv/bin/pytest test -v
```

`lint.yml` runs `ruff check . --exclude _gh_automations`.

Docs check, with the standard library only:

```bash
python3 docs/check_examples.py
```

## Other checks in CI

| Workflow | Check |
| :--- | :--- |
| `opm-check.yml` | The plugin entry points |
| `license_check.yml` | The licenses of the dependencies |
| `pip_audit.yml` | Known vulnerabilities in the dependencies |
| `repo-health.yml` | The required files, with `version.py` as the version file |

## Rules that the tests enforce

- A `get.info` reply keeps the session context of its request.
- `get_ifaces` leaves out `lo` and devices without an IPv4 address.
- `get_wifi` passes `--rescan no` and a time limit of 5 seconds to `nmcli`.
- When `nmcli` is absent or passes the limit, the two readers return empty results.
- `get_wifi` removes the backslash escapes of terse output from the network name.

## Other rules

- Do not edit `version.py` by hand.
- When you add or change a bus message or an `nmcli` command, update `docs/bus-messages.md` and run the docs check.
