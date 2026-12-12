import json
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import build  # noqa: E402

TOOLS = shutil.which("sing-box") and shutil.which("mihomo")


class ParseTest(unittest.TestCase):
    def test_local_types(self):
        rules = build.parse_local(
            "# comment\nDOMAIN,a.example\nDOMAIN-SUFFIX,b.example\nIP-CIDR,192.0.2.0/24\n"
            "IP-CIDR6,2001:db8::/32\n",
            "t",
        )
        self.assertEqual(rules.domains, {"a.example"})
        self.assertEqual(rules.suffixes, {"b.example"})
        self.assertEqual(rules.cidrs, {"192.0.2.0/24", "2001:db8::/32"})

    def test_local_rejects(self):
        for line in (
            "DOMAIN-KEYWORD,example",
            "DOMAIN,a.example,DIRECT",
            "DOMAIN,A.example",
            "DOMAIN,-a.example",
            "IP-CIDR,192.0.2.1/24",
            "IP-CIDR,2001:db8::/32",
            "DOMAIN,a.example\nDOMAIN,a.example",
        ):
            with self.subTest(line=line), self.assertRaises(build.BuildError):
                build.parse_local(line, "t")

    def test_upstream_domains(self):
        rules = build.parse_upstream_domains("+.a.example\nb.example\n\n", "t")
        self.assertEqual(rules.suffixes, {"a.example"})
        self.assertEqual(rules.domains, {"b.example"})
        with self.assertRaises(build.BuildError):
            build.parse_upstream_domains("regexp:.*", "t")


def rule_set(name, upstream=False, **kinds):
    return build.RuleSet(name, build.Rules(**{key: set(value) for key, value in kinds.items()}), upstream)


class OrderTest(unittest.TestCase):
    def test_earlier_suffix_hides_local_entry(self):
        errors = build.check_order([
            rule_set("wide", upstream=True, suffixes={"example"}),
            rule_set("narrow", domains={"a.b.example"}, suffixes={"c.example"}),
        ])
        self.assertEqual(len(errors), 2)

    def test_earlier_domain_does_not_hide_suffix(self):
        self.assertEqual(build.check_order([
            rule_set("one", domains={"a.example"}),
            rule_set("two", suffixes={"a.example"}),
        ]), [])

    def test_upstream_entries_can_be_hidden(self):
        self.assertEqual(build.check_order([
            rule_set("local", suffixes={"a.example"}),
            rule_set("wide", upstream=True, domains={"x.a.example"}),
        ]), [])

    def test_earlier_network_hides_local_network(self):
        errors = build.check_order([
            rule_set("wide", upstream=True, cidrs={"192.0.2.0/24"}),
            rule_set("narrow", cidrs={"192.0.2.128/25"}),
        ])
        self.assertEqual(len(errors), 1)


class DropTest(unittest.TestCase):
    def test_one_upstream_list_decreases(self):
        merged = rule_set("up", upstream=True, suffixes={"a.example", "b.example"})
        merged.sources = {"geosite/a": 100, "geosite/b": 2}
        previous = {"sources": {"geosite/a": 100, "geosite/b": 10}}
        self.assertEqual(len(build.check_drop([merged], previous, 0.3)), 1)
        self.assertEqual(build.check_drop([merged], {}, 0.3), [])


class BeforeTest(unittest.TestCase):
    def test_before(self):
        first, second = rule_set("first"), rule_set("second")
        first.before = ["second"]
        self.assertEqual(build.check_before([first, second]), [])
        self.assertEqual(len(build.check_before([second, first])), 1)
        first.before = ["unknown"]
        with self.assertRaises(build.BuildError):
            build.check_before([first])


class RepositoryTest(unittest.TestCase):
    def test_local_sets_are_valid(self):
        config = tomllib.loads((ROOT / "sets.toml").read_text(encoding="utf-8"))
        names = {spec["name"] for spec in config["set"]}
        for path in (ROOT / "rules").glob("*.list"):
            self.assertIn(path.stem, names)
            build.parse_local(path.read_text(encoding="utf-8"), str(path))
        for spec in config.get("aggregate", []):
            self.assertTrue(set(spec["members"]) <= names)


@unittest.skipUnless(TOOLS, "sing-box and mihomo are not installed")
class BuildTest(unittest.TestCase):
    def test_build(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            (root / "rules").mkdir(parents=True)
            (root / "sets.toml").write_text(
                '[[set]]\nname = "one"\n'
                '[[set]]\nname = "wide"\ngeosite = ["wide"]\ngeoip = ["wide"]\nsurge = false\n'
                '[[aggregate]]\nname = "all"\nmembers = ["one", "wide"]\n',
                encoding="utf-8",
            )
            (root / "rules" / "one.list").write_text(
                "DOMAIN,exact.one.example\nDOMAIN-SUFFIX,suffix.one.example\nIP-CIDR,192.0.2.0/24\n",
                encoding="utf-8",
            )
            upstream = Path(directory) / "upstream"
            (upstream / "geosite").mkdir(parents=True)
            (upstream / "geoip").mkdir()
            (upstream / "geosite" / "wide.list").write_text("+.wide.example\n", encoding="utf-8")
            (upstream / "geoip" / "wide.list").write_text("198.51.100.0/24\n", encoding="utf-8")
            out = Path(directory) / "out"

            build.build(root, out, {}, build.Upstream(upstream))

            files = {path.name for path in out.iterdir()}
            self.assertEqual(files, {
                "one.list", "one-domain.mrs", "one-ip.mrs", "one.srs",
                "wide-domain.mrs", "wide-ip.mrs", "wide.srs",
                "all.list", "all-domain.mrs", "all-ip.mrs", "all.srs",
                "counts.json", "SHA256SUMS",
            })
            self.assertIn("IP-CIDR,192.0.2.0/24,no-resolve", (out / "one.list").read_text())
            counts = json.loads((out / "counts.json").read_text())
            self.assertEqual(counts["sets"]["all"]["total"], 5)
            for target, expected in (
                ("exact.one.example", True),
                ("a.exact.one.example", False),
                ("a.suffix.one.example", True),
                ("suffix.one.example", True),
                ("192.0.2.9", True),
                ("other.example", False),
            ):
                with self.subTest(target=target):
                    self.assertEqual(self.match(out / "one.srs", target), expected)

            self.assertEqual(self.mrs_text(out / "one-domain.mrs", "domain"),
                             ["+.suffix.one.example", "exact.one.example"])
            self.assertEqual(self.mrs_text(out / "all-ip.mrs", "ipcidr"), ["192.0.2.0/24", "198.51.100.0/24"])
            self.assertEqual(counts["sources"], {"geosite/wide": 1, "geoip/wide": 1})

            for number, (previous, change) in enumerate((
                ({}, None),
                ({"sources": {"geosite/wide": 10}}, None),
                ({"files": ["gone.srs"]}, None),
                ({}, ""),
            )):
                with self.subTest(case=number), self.assertRaises(build.BuildError):
                    if change is not None:
                        (upstream / "geosite" / "wide.list").write_text(change, encoding="utf-8")
                    target = out if number == 0 else Path(directory) / f"out{number}"
                    build.build(root, target, previous, build.Upstream(upstream))

    def test_bootstrap(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            (root / "rules").mkdir(parents=True)
            (root / "bootstrap").mkdir()
            (root / "sets.toml").write_text('[[set]]\nname = "one"\n', encoding="utf-8")
            (root / "rules" / "one.list").write_text("DOMAIN,one.example\n", encoding="utf-8")
            shutil.copy(ROOT / "bootstrap" / "sfa-bootstrap.json", root / "bootstrap")
            out = Path(directory) / "out"
            build.build(root, out, {}, build.Upstream(Path(directory)))
            self.assertEqual((out / "sfa-bootstrap.json").read_bytes(),
                             (ROOT / "bootstrap" / "sfa-bootstrap.json").read_bytes())
            self.assertIn("sfa-bootstrap.json", json.loads((out / "counts.json").read_text())["files"])

            (root / "bootstrap" / "bad.json").write_text('{"outbounds": [{"type": "unknown"}]}', encoding="utf-8")
            with self.assertRaises(build.BuildError):
                build.build(root, Path(directory) / "out2", {}, build.Upstream(Path(directory)))

    @staticmethod
    def mrs_text(path, behavior):
        with tempfile.TemporaryDirectory() as directory:
            text = Path(directory) / "rules.txt"
            subprocess.run(["mihomo", "convert-ruleset", behavior, "mrs", str(path), str(text)], check=True,
                           capture_output=True)
            return sorted(line for line in text.read_text().splitlines() if line)

    @staticmethod
    def match(path, target):
        result = subprocess.run(
            ["sing-box", "rule-set", "match", "--format", "binary", str(path), target],
            capture_output=True, text=True, check=True,
        )
        return any(line.startswith("match") for line in (result.stdout + result.stderr).splitlines())


if __name__ == "__main__":
    unittest.main()
