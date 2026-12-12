#!/usr/bin/env python3
"""Make the rule sets of sets.toml for Surge, mihomo, and sing-box.

The script stops with an error when:
- a source file has an incorrect line;
- an upstream list is not available or is empty;
- an upstream list has much fewer entries than in the previous release;
- the order of sets.toml does not obey a "before" constraint;
- an earlier set hides an entry of a local set;
- a file of the previous release is missing;
- sing-box does not accept a bootstrap profile.

The script also copies each profile of bootstrap/ to the release files.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

UPSTREAM_URL = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo"
MAX_DROP = 0.30
LABEL = re.compile(r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?")


class BuildError(Exception):
    pass


@dataclass
class Rules:
    domains: set[str] = field(default_factory=set)
    suffixes: set[str] = field(default_factory=set)
    cidrs: set[str] = field(default_factory=set)

    def total(self) -> int:
        return len(self.domains) + len(self.suffixes) + len(self.cidrs)

    def update(self, other: Rules) -> None:
        self.domains |= other.domains
        self.suffixes |= other.suffixes
        self.cidrs |= other.cidrs

    def counts(self) -> dict[str, int]:
        return {
            "domain": len(self.domains),
            "suffix": len(self.suffixes),
            "cidr": len(self.cidrs),
            "total": self.total(),
        }


@dataclass
class RuleSet:
    name: str
    rules: Rules
    upstream: bool
    surge: bool = True
    aggregate: bool = False
    before: list[str] = field(default_factory=list)
    sources: dict[str, int] = field(default_factory=dict)


def check_domain(value: str, where: str) -> str:
    labels = value.split(".")
    if len(value) > 253 or not all(LABEL.fullmatch(label) for label in labels):
        raise BuildError(f"{where}: incorrect domain {value!r}")
    return value


def check_cidr(value: str, where: str) -> str:
    try:
        return str(ipaddress.ip_network(value, strict=True))
    except ValueError as error:
        raise BuildError(f"{where}: incorrect CIDR {value!r}: {error}") from None


def parse_local(text: str, origin: str) -> Rules:
    """Parse a local list. Each line is DOMAIN, DOMAIN-SUFFIX, IP-CIDR, or IP-CIDR6 and one value."""
    rules = Rules()
    seen: set[tuple[str, str]] = set()
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        where = f"{origin}:{number}"
        parts = [part.strip() for part in line.split(",")]
        if len(parts) != 2:
            raise BuildError(f"{where}: a line must have a type and one value, without a policy")
        kind, value = parts
        if value != value.lower():
            raise BuildError(f"{where}: write the value in lowercase")
        if (kind, value) in seen:
            raise BuildError(f"{where}: duplicate rule {line!r}")
        seen.add((kind, value))
        if kind == "DOMAIN":
            rules.domains.add(check_domain(value, where))
        elif kind == "DOMAIN-SUFFIX":
            rules.suffixes.add(check_domain(value, where))
        elif kind in ("IP-CIDR", "IP-CIDR6"):
            cidr = check_cidr(value, where)
            if (kind == "IP-CIDR6") != (":" in cidr):
                raise BuildError(f"{where}: {kind} does not agree with the address family of {value!r}")
            rules.cidrs.add(cidr)
        else:
            raise BuildError(f"{where}: unknown rule type {kind!r}")
    return rules


def parse_upstream_domains(text: str, origin: str) -> Rules:
    """Parse a meta-rules-dat domain list: "+.example.com" is a suffix, "example.com" is one domain."""
    rules = Rules()
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        where = f"{origin}:{number}"
        if line.startswith("+."):
            rules.suffixes.add(check_domain(line[2:], where))
        else:
            rules.domains.add(check_domain(line, where))
    return rules


def parse_upstream_cidrs(text: str, origin: str) -> Rules:
    rules = Rules()
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if line and not line.startswith("#"):
            rules.cidrs.add(check_cidr(line, f"{origin}:{number}"))
    return rules


def fetch(url: str, attempts: int = 3) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "proxy-rules-build"})
    for attempt in range(1, attempts + 1):
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return response.read().decode("utf-8")
        except Exception as error:  # noqa: BLE001 - report the type only, then try again
            if attempt == attempts:
                raise BuildError(f"cannot get {url}: {type(error).__name__}") from None
            time.sleep(5 * attempt)
    raise AssertionError("unreachable")


class Upstream:
    """Gives the text of an upstream list from the network, or from a directory for tests."""

    def __init__(self, directory: Path | None = None) -> None:
        self.directory = directory

    def text(self, kind: str, name: str) -> str:
        if self.directory is not None:
            path = self.directory / kind / f"{name}.list"
            if not path.is_file():
                raise BuildError(f"no upstream list {kind}/{name}")
            return path.read_text(encoding="utf-8")
        return fetch(f"{UPSTREAM_URL}/{kind}/{name}.list")


def load_sets(config: dict, rules_dir: Path, upstream: Upstream) -> tuple[list[RuleSet], list[RuleSet]]:
    ordered: list[RuleSet] = []
    names: set[str] = set()
    for spec in config.get("set", []):
        name = spec["name"]
        if name in names:
            raise BuildError(f"set {name!r} occurs two times in sets.toml")
        names.add(name)
        local_path = rules_dir / f"{name}.list"
        is_upstream = bool(spec.get("geosite") or spec.get("geoip"))
        if is_upstream and local_path.exists():
            raise BuildError(f"set {name!r} has upstream lists and {local_path}: use one source")
        rules = Rules()
        sources: dict[str, int] = {}
        if is_upstream:
            lists = [("geosite", item, parse_upstream_domains) for item in spec.get("geosite", [])]
            lists += [("geoip", item, parse_upstream_cidrs) for item in spec.get("geoip", [])]
            for kind, item, parse in lists:
                source = f"{kind}/{item}"
                part = parse(upstream.text(kind, item), source)
                if part.total() == 0:
                    raise BuildError(f"upstream list {source} is empty")
                sources[source] = part.total()
                rules.update(part)
        elif local_path.is_file():
            rules = parse_local(local_path.read_text(encoding="utf-8"), str(local_path))
        else:
            raise BuildError(f"set {name!r} has no upstream lists and no {local_path}")
        if rules.total() == 0:
            raise BuildError(f"set {name!r} is empty: remove it from sets.toml")
        ordered.append(
            RuleSet(name, rules, is_upstream, spec.get("surge", True), before=spec.get("before", []), sources=sources)
        )

    known = {rule_set.name: rule_set for rule_set in ordered}
    aggregates: list[RuleSet] = []
    for spec in config.get("aggregate", []):
        name = spec["name"]
        if name in names:
            raise BuildError(f"aggregate {name!r} has the same name as a set")
        names.add(name)
        rules = Rules()
        for member in spec["members"]:
            if member not in known:
                raise BuildError(f"aggregate {name!r} refers to the unknown set {member!r}")
            rules.update(known[member].rules)
        aggregates.append(RuleSet(name, rules, False, spec.get("surge", True), aggregate=True))

    for path in sorted(rules_dir.glob("*.list")):
        if path.stem not in known:
            raise BuildError(f"{path} is not in sets.toml")
    return ordered, aggregates


def parents(domain: str) -> list[str]:
    """Give the domain and each parent domain: a.b.c gives a.b.c, b.c, c."""
    labels = domain.split(".")
    return [".".join(labels[index:]) for index in range(len(labels))]


def check_before(ordered: list[RuleSet]) -> list[str]:
    """Make sure that each set comes before the sets in its "before" list."""
    position = {rule_set.name: index for index, rule_set in enumerate(ordered)}
    errors = []
    for index, rule_set in enumerate(ordered):
        for later in rule_set.before:
            if later not in position:
                raise BuildError(f"set {rule_set.name!r} refers to the unknown set {later!r}")
            if position[later] < index:
                errors.append(f"set {rule_set.name!r} must come before set {later!r}")
    return errors


def check_order(ordered: list[RuleSet]) -> list[str]:
    """Find each entry of a local set that an earlier set always matches first."""
    errors: list[str] = []
    earlier_suffixes: dict[str, str] = {}
    earlier_domains: dict[str, str] = {}
    earlier_networks: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = []
    for rule_set in ordered:
        if not rule_set.upstream:
            for domain in sorted(rule_set.rules.domains):
                owner = earlier_domains.get(domain) or next(
                    (earlier_suffixes[p] for p in parents(domain) if p in earlier_suffixes), None
                )
                if owner:
                    errors.append(f"set {owner!r} hides DOMAIN {domain} of set {rule_set.name!r}")
            for suffix in sorted(rule_set.rules.suffixes):
                owner = next((earlier_suffixes[p] for p in parents(suffix) if p in earlier_suffixes), None)
                if owner:
                    errors.append(f"set {owner!r} hides DOMAIN-SUFFIX {suffix} of set {rule_set.name!r}")
            for cidr in sorted(rule_set.rules.cidrs):
                network = ipaddress.ip_network(cidr)
                owner = next(
                    (name for other, name in earlier_networks
                     if other.version == network.version and network.subnet_of(other)),
                    None,
                )
                if owner:
                    errors.append(f"set {owner!r} hides IP-CIDR {cidr} of set {rule_set.name!r}")
        for domain in rule_set.rules.domains:
            earlier_domains.setdefault(domain, rule_set.name)
        for suffix in rule_set.rules.suffixes:
            earlier_suffixes.setdefault(suffix, rule_set.name)
        earlier_networks.extend((ipaddress.ip_network(cidr), rule_set.name) for cidr in rule_set.rules.cidrs)
    return errors


def check_drop(ordered: list[RuleSet], previous: dict, max_drop: float) -> list[str]:
    """Compare each upstream list with the previous release. Local sets can decrease freely."""
    errors = []
    earlier = previous.get("sources", {})
    for rule_set in ordered:
        for source, now in rule_set.sources.items():
            before = earlier.get(source)
            if before and now < before * (1 - max_drop):
                errors.append(f"upstream list {source} decreased from {before} to {now} entries")
    return errors


def surge_text(rules: Rules) -> str:
    lines = [f"DOMAIN,{value}" for value in sorted(rules.domains)]
    lines += [f"DOMAIN-SUFFIX,{value}" for value in sorted(rules.suffixes)]
    for cidr in sorted(rules.cidrs):
        kind = "IP-CIDR6" if ":" in cidr else "IP-CIDR"
        lines.append(f"{kind},{cidr},no-resolve")
    return "\n".join(lines) + "\n"


def singbox_source(rules: Rules) -> dict:
    # Fields of different types in one sing-box rule must all match, so domains and CIDRs are separate rules.
    items = []
    domain_rule = {}
    if rules.domains:
        domain_rule["domain"] = sorted(rules.domains)
    if rules.suffixes:
        domain_rule["domain_suffix"] = sorted(rules.suffixes)
    if domain_rule:
        items.append(domain_rule)
    if rules.cidrs:
        items.append({"ip_cidr": sorted(rules.cidrs)})
    return {"version": 3, "rules": items}


def run(command: list[str]) -> None:
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise BuildError(f"{command[0]} stopped with code {result.returncode}: {result.stderr.strip()[-500:]}")


def write_outputs(rule_set: RuleSet, out: Path, work: Path) -> None:
    rules, name = rule_set.rules, rule_set.name
    if rule_set.surge:
        (out / f"{name}.list").write_text(surge_text(rules), encoding="utf-8")

    if rules.domains or rules.suffixes:
        text = work / f"{name}-domain.txt"
        lines = sorted(rules.domains) + [f"+.{value}" for value in sorted(rules.suffixes)]
        text.write_text("\n".join(lines) + "\n", encoding="utf-8")
        run(["mihomo", "convert-ruleset", "domain", "text", str(text), str(out / f"{name}-domain.mrs")])
    if rules.cidrs:
        text = work / f"{name}-ip.txt"
        text.write_text("\n".join(sorted(rules.cidrs)) + "\n", encoding="utf-8")
        run(["mihomo", "convert-ruleset", "ipcidr", "text", str(text), str(out / f"{name}-ip.mrs")])

    source = work / f"{name}.json"
    source.write_text(json.dumps(singbox_source(rules), indent=1), encoding="utf-8")
    run(["sing-box", "rule-set", "compile", "--output", str(out / f"{name}.srs"), str(source)])


def copy_bootstrap(directory: Path, out: Path) -> None:
    """Copy each bootstrap profile to the release files after sing-box accepts it."""
    if not directory.is_dir():
        return
    for path in sorted(directory.glob("*.json")):
        if (out / path.name).exists():
            raise BuildError(f"{path} has the same name as a rule set file")
        run(["sing-box", "check", "-c", str(path)])
        (out / path.name).write_bytes(path.read_bytes())


def notes(ordered: list[RuleSet], aggregates: list[RuleSet]) -> str:
    lines = ["| Set | Source | Domains | Suffixes | CIDRs |", "| --- | --- | ---: | ---: | ---: |"]
    for rule_set in ordered + aggregates:
        counts = rule_set.rules.counts()
        source = "upstream" if rule_set.upstream else ("aggregate" if rule_set.aggregate else "local")
        lines.append(
            f"| `{rule_set.name}` | {source} | {counts['domain']} | {counts['suffix']} | {counts['cidr']} |"
        )
    return "\n".join(lines) + "\n"


def build(root: Path, out: Path, previous: dict, upstream: Upstream, max_drop: float = MAX_DROP) -> str:
    config = tomllib.loads((root / "sets.toml").read_text(encoding="utf-8"))
    ordered, aggregates = load_sets(config, root / "rules", upstream)
    errors = check_before(ordered) + check_order(ordered) + check_drop(ordered, previous, max_drop)
    if errors:
        raise BuildError("\n".join(errors))
    if out.exists() and any(out.iterdir()):
        raise BuildError(f"{out} is not empty")
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as work:
        for rule_set in ordered + aggregates:
            write_outputs(rule_set, out, Path(work))
    copy_bootstrap(root / "bootstrap", out)
    files = sorted(path.name for path in out.iterdir())
    missing = sorted(set(previous.get("files", [])) - set(files))
    if missing:
        # A client that refers to a missing file gets an error. Remove a file only on purpose.
        raise BuildError(f"these files of the previous release are missing: {', '.join(missing)}")
    counts = {
        "sets": {rule_set.name: rule_set.rules.counts() for rule_set in ordered + aggregates},
        "sources": {source: n for rule_set in ordered for source, n in rule_set.sources.items()},
        "files": files,
    }
    (out / "counts.json").write_text(json.dumps(counts, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    sums = [
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}"
        for path in sorted(out.iterdir())
    ]
    (out / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")
    return notes(ordered, aggregates)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--previous", type=Path, help="counts.json of the previous release")
    parser.add_argument("--notes", type=Path, help="write a Markdown table of the counts to this file")
    parser.add_argument("--upstream-dir", type=Path, help="read upstream lists from this directory")
    args = parser.parse_args(argv)
    previous = {}
    if args.previous and args.previous.is_file():
        previous = json.loads(args.previous.read_text(encoding="utf-8"))
    try:
        table = build(args.root, args.out, previous, Upstream(args.upstream_dir))
    except BuildError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    if args.notes:
        args.notes.write_text(table, encoding="utf-8")
    print(table, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
