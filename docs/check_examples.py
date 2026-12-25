"""Compare the tables and blocks of README.md and docs/ with the source.

Reads the source as text and as an AST. It does not import the package.
Exits 1 on a difference.
"""
import ast
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ast.parse((ROOT / "ovos_PHAL_plugin_network_manager" / "__init__.py").read_text())
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
PAGES = {p.relative_to(ROOT).as_posix(): p.read_text()
         for p in [ROOT / "README.md", ROOT / "AGENTS.md", *sorted((ROOT / "docs").glob("*.md"))]}
PLACEHOLDERS = {"network_name": "NAME", "secret_phrase": "PASSWORD"}
ERRORS = []


def check(what, documented, actual):
    if documented != actual:
        ERRORS.append(f"{what}: pages say {documented!r}, source says {actual!r}")
    else:
        print(f"ok: {what}")


def functions(body):
    return {n.name: n for n in body if isinstance(n, ast.FunctionDef)}


def classes():
    return {n.name: n for n in SOURCE.body if isinstance(n, ast.ClassDef)}


def commands(func):
    found = []
    for node in ast.walk(func):
        if isinstance(node, ast.List) and node.elts and isinstance(node.elts[0], ast.Constant) \
                and node.elts[0].value == "nmcli":
            words = [e.value if isinstance(e, ast.Constant) else PLACEHOLDERS[e.id] for e in node.elts]
            found.append((node.lineno, " ".join(words)))
    return [cmd for _, cmd in sorted(found)]


def source_contract():
    methods = functions(classes()["NetworkManagerPlugin"].body)
    module_functions = functions(SOURCE.body)
    routes = {}
    for node in ast.walk(methods["__init__"]):
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "self.bus.on":
            routes[node.args[0].value] = node.args[1].attr
    requests, replies, nmcli, errors = {}, {}, {}, set()
    for topic, name in routes.items():
        keys, sent, cmds = set(), set(), commands(methods[name])
        for node in ast.walk(methods[name]):
            if not isinstance(node, ast.Call):
                continue
            func = ast.unparse(node.func)
            if func == "message.data.get":
                keys.add(node.args[0].value)
            elif func in module_functions:
                cmds += commands(module_functions[func])
            elif func == "self.bus.emit":
                out = node.args[0]
                if ast.unparse(out.func) == "message.response":
                    reply, data = topic + ".response", out.args[0]
                else:
                    reply, data = out.args[0].value, out.args[1] if len(out.args) > 1 else None
                sent.add(reply)
                replies.setdefault(reply, set()).update(k.value for k in data.keys) if data else \
                    replies.setdefault(reply, set())
                if data and reply.endswith("connection.failure"):
                    values = {k.value: v.value for k, v in zip(data.keys, data.values)}
                    errors.add((str(values["errorCode"]), values["errorMessage"]))
        requests[topic] = (keys, sent)
        nmcli[topic] = sorted(cmds)
    return requests, replies, nmcli, errors


def table(page, first_header, second_header):
    rows, inside = [], False
    for line in PAGES[page].splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")] if line.startswith("|") else []
        if cells[:2] == [first_header, second_header]:
            inside = True
        elif inside and not cells:
            break
        elif inside and not cells[0].startswith(":"):
            rows.append(cells)
    if not rows:
        ERRORS.append(f"{page}: no table with the header {first_header} | {second_header}")
    return rows


def ticks(cell):
    return set(re.findall(r"`([^`]+)`", cell))


def main():
    requests, replies, nmcli, errors = source_contract()
    page = "docs/bus-messages.md"

    check("requests table", {ticks(r[0]).pop(): (ticks(r[1]), ticks(r[2]))
                             for r in table(page, "Request", "Request data")}, requests)
    check("replies table", {ticks(r[0]).pop(): ticks(r[1]) for r in table(page, "Reply", "Data")}, replies)
    check("nmcli table", {ticks(r[0]).pop(): sorted(ticks(r[1]))
                          for r in table(page, "Request", "Command")}, nmcli)
    check("error table", {(ticks(r[0]).pop(), ticks(r[1]).pop())
                          for r in table(page, "errorCode", "errorMessage")}, errors)

    timeout = next(n.value.value for n in SOURCE.body
                   if isinstance(n, ast.Assign) and n.targets[0].id == "NMCLI_TIMEOUT")
    check("nmcli time limit", re.findall(r"time limit of (\d+) seconds", PAGES[page]), [str(timeout)])

    known = set(requests) | set(replies)
    used = set()
    for text in PAGES.values():
        used |= set(re.findall(r"ovos\.phal\.nm\.[a-z.]*[a-z]", text))
    check("message names in the pages that the source does not have", used - known, set())

    groups = PROJECT["entry-points"]
    registered = {(group, target.split(":")[1]) for group in ("opm.phal", "opm.phal.admin")
                  for target in groups[group].values()}
    check("entry point table", {(ticks(r[0]).pop(), ticks(r[1]).pop())
                                for r in table("docs/run-modes.md", "Group", "Class")}, registered)

    names = {name for group in groups.values() for name in group}
    blocks = 0
    for name, text in PAGES.items():
        for block in re.findall(r"^ *```json\n(.*?)^ *```", text, re.S | re.M):
            blocks += 1
            section = dict(json.loads(block)["PHAL"])
            section.update(section.pop("admin", {}))
            check(f"plugin name in a config block of {name}", set(section), names)
        for block in re.findall(r"^```python\n(.*?)^```", text, re.S | re.M):
            ast.parse(block)
    print(f"config blocks compared: {blocks}")

    (plugin,) = names
    check("configuration table", {(ticks(r[0]).pop(), r[1]) for r in table("README.md", "Key", "Default")},
          {(f"PHAL.{plugin}.enabled", "not set"), (f"PHAL.admin.{plugin}.enabled", "not set")})
    words = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"]
    check("request count of the index", re.findall(r"answers (\w+) request", PAGES["docs/index.md"]),
          [words[len(requests)]])

    for error in ERRORS:
        print(f"DIFFERENCE {error}")
    print(f"pages read: {len(PAGES)}, requests: {len(requests)}, replies: {len(replies)}, "
          f"differences: {len(ERRORS)}")
    sys.exit(1 if ERRORS else 0)


if __name__ == "__main__":
    main()
