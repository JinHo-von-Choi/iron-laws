"""
오철칙 취약 의존성 도달성과 OpenVEX 시험
- 영향 함수 정보가 있는 권고만 reachable·no_evidence를 판정하고, 없으면 undetermined다.
- OpenVEX는 affected·under_investigation만 자동으로 쓰고, not_affected는 사람이 남긴 판정(justification)에서만 나온다.
작성자: 최진호
작성일: 2026-10-12
"""

import json
from pathlib import Path

from typer.testing import CliRunner

from iron_laws.cli import app
from iron_laws.deps.reach import reachability
from iron_laws.engine.source import SourceFile
from iron_laws.mcp_server import IronLawsTools, ServerSettings

runner = CliRunner()


def _advisory(aid: str, name: str, functions: list[str] | None) -> dict:
    affected = {"package": {"ecosystem": "PyPI", "name": name}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "6.0"}]}]}
    if functions is not None:
        affected["ecosystem_specific"] = {"affected_functions": functions}
    return {"id": aid, "modified": "2026-01-01T00:00:00Z", "summary": "x", "affected": [affected], "database_specific": {"severity": "HIGH"}}


def _project(tmp_path: Path, code: str) -> tuple[Path, Path]:
    project = tmp_path / "proj"
    project.mkdir(parents=True)
    (project / "requirements.txt").write_text("PyYAML==5.3\nrequests==2.0\n", encoding="utf-8")
    (project / "app.py").write_text(code, encoding="utf-8")
    db = tmp_path / "osv"
    db.mkdir()
    (db / "a.json").write_text(json.dumps(_advisory("GHSA-yaml-load", "pyyaml", ["yaml.load"])), encoding="utf-8")
    (db / "b.json").write_text(json.dumps(_advisory("GHSA-req", "requests", None)), encoding="utf-8")
    return project, db


def _statuses(result) -> dict[str, str]:
    return {s["vulnerability"]["name"]: s["status"] for s in json.loads(result.stdout)["statements"]}


def test_reachable_no_evidence_and_undetermined(tmp_path: Path):
    project, db = _project(tmp_path, "import yaml\n\ndef read(text):\n    return yaml.load(text)\n")
    data = json.loads(runner.invoke(app, ["deps", str(project), "--advisory-db", str(db), "--format", "json", "--reachability"]).stdout)
    reach = {a["id"]: a["reachability"] for lock in data["locks"] for f in lock["findings"] for a in f["advisories"]}
    assert reach["GHSA-yaml-load"]["status"] == "reachable" and reach["GHSA-yaml-load"]["locations"] == ["app.py:4"]
    assert reach["GHSA-req"]["status"] == "undetermined"
    project2, db2 = _project(tmp_path / "b", "import yaml\n\ndef read(text):\n    return yaml.safe_load(text)\n")
    data = json.loads(runner.invoke(app, ["deps", str(project2), "--advisory-db", str(db2), "--format", "json", "--reachability"]).stdout)
    assert {a["id"]: a["reachability"]["status"] for lock in data["locks"] for f in lock["findings"] for a in f["advisories"]}["GHSA-yaml-load"] == "no_evidence"


def test_maven_sbom_tracks_transitive_java_call_and_leaves_unresolved_versions_distinct(tmp_path: Path):
    project = tmp_path / "app"
    project.mkdir()
    (project / "pom.xml").write_text("<project><groupId>example</groupId><artifactId>app</artifactId><version>1.0</version></project>")
    source = project / "App.java"
    source.write_text("import example.vendor.Client;\nclass App { void run() { Client.sample(); } }\n", encoding="utf-8")
    inventory = tmp_path / "build.cdx.json"
    inventory.write_text(json.dumps({
        "bomFormat": "CycloneDX", "metadata": {"component": {"bom-ref": "root", "purl": "pkg:maven/example/app@1.0"}},
        "components": [{"bom-ref": "sdk", "purl": "pkg:maven/example/sdk@1.0"}, {"bom-ref": "client", "purl": "pkg:maven/example/client@2.0"}],
        "dependencies": [{"ref": "root", "dependsOn": ["sdk"]}, {"ref": "sdk", "dependsOn": ["client"]}],
    }), encoding="utf-8")
    db = tmp_path / "osv"
    db.mkdir()
    advisory = _advisory("GHSA-maven-client", "example:client", ["example.vendor.Client#sample"])
    advisory["affected"][0]["package"]["ecosystem"] = "Maven"
    (db / "client.json").write_text(json.dumps(advisory), encoding="utf-8")
    args = ["deps", str(project), "--advisory-db", str(db), "--maven-sbom", str(inventory), "--reachability", "--format", "json"]

    def inventory_lock(result):
        return next(lock for lock in json.loads(result.stdout)["locks"] if lock["kind"] == "cyclonedx")

    result = runner.invoke(app, args)
    assert result.exit_code == 1, result.output
    lock = inventory_lock(result)
    finding, = lock["findings"]
    assert finding["direct"] is False and finding["via_direct"] == ["example:sdk"]
    assert finding["advisories"][0]["reachability"]["locations"] == ["App.java:2"]
    source.write_text(
        "import example.vendor.Client;\n"
        "class App { void unrelated(Object Client) {}\n"
        "void run() { Client.sample(); }\n"
        "void different(Local Client) { Client.sample(); }\n"
        "void local() { Local Client = new Local(); Client.sample(); } }\n",
        encoding="utf-8",
    )
    lock = inventory_lock(runner.invoke(app, args))
    assert lock["findings"][0]["advisories"][0]["reachability"]["locations"] == ["App.java:3"]
    source.write_text(
        "import static example.vendor.Client.sample;\n"
        "class Parent { void sample() {} }\n"
        "class Child extends Parent { void run() { sample(); } }\n"
        "class Independent extends Object { void run() { sample(); } }\n"
        "class Plain {} class WithPlainParent extends Plain { void run() { sample(); } }\n",
        encoding="utf-8",
    )
    lock = inventory_lock(runner.invoke(app, args))
    assert lock["findings"][0]["advisories"][0]["reachability"]["locations"] == ["App.java:4", "App.java:5"]
    source.write_text(
        "import static example.vendor.Client.sample;\n"
        "class Child extends external.Unknown { void run() { sample(); } }\n",
        encoding="utf-8",
    )
    lock = inventory_lock(runner.invoke(app, args))
    assert lock["findings"][0]["advisories"][0]["reachability"]["status"] == "undetermined"
    source.write_text("class App { static class Client {static void sample() {}} void run() { Client.sample(); } }", encoding="utf-8")
    lock = inventory_lock(runner.invoke(app, args))
    assert lock["findings"][0]["advisories"][0]["reachability"]["status"] == "no_evidence"

    other_module = project / "other"
    other_module.mkdir()
    (other_module / "pom.xml").write_text(
        "<project><groupId>example</groupId><artifactId>sibling</artifactId><version>1.0</version>"
        "<dependencies><dependency><groupId>example</groupId><artifactId>other</artifactId>"
        "<version>1.0</version></dependency><dependency><groupId>example</groupId><artifactId>client</artifactId>"
        "<version>7.0</version></dependency></dependencies></project>",
        encoding="utf-8",
    )
    (other_module / "Sibling.java").write_text("import example.vendor.Client; class Sibling { void run() { Client.sample(); } }")
    other = _advisory("GHSA-maven-other", "example:other", None)
    other["affected"][0]["package"]["ecosystem"] = "Maven"
    (db / "other.json").write_text(json.dumps(other), encoding="utf-8")
    cli = json.loads(runner.invoke(app, args).stdout)
    mcp = IronLawsTools(ServerSettings(tmp_path)).deps("app", "osv", "build.cdx.json", reachability=True)
    for data in (cli, mcp):
        advisories = {advisory["id"] for lock in data["locks"] for finding in lock["findings"] for advisory in finding["advisories"]}
        assert advisories == {"GHSA-maven-client", "GHSA-maven-other"}
        client = next(row for lock in data["locks"] for f in lock["findings"] for row in f["advisories"] if row["id"] == "GHSA-maven-client")
        assert client["reachability"]["status"] == "no_evidence"
    inventory_only = IronLawsTools(ServerSettings(tmp_path)).deps("build.cdx.json", "osv", "build.cdx.json")
    assert len(inventory_only["locks"]) == 1
    (project / "pom.xml").unlink()
    lock = inventory_lock(runner.invoke(app, args))
    assert lock["findings"][0]["advisories"][0]["reachability"]["status"] == "undetermined"


def test_maven_reachability_only_shadows_dependencies_in_the_owning_module():
    use = "import example.vendor.Client;\nclass App { void run() { Client.sample(); } }"
    sources = [
        SourceFile(Path("first/pom.xml"), "<project/>"),
        SourceFile(Path("second/pom.xml"), "<project/>"),
        SourceFile(Path("first/src/main/java/App.java"), use),
        SourceFile(Path("second/src/main/java/App.java"), use),
        SourceFile(Path("second/src/main/java/Client.java"), "package example.vendor; public class Client { public static void sample() {} }"),
    ]
    result = reachability(sources, "Maven", "example:client", ["example.vendor.Client#sample"])
    assert result.status == "reachable"
    assert result.locations == ["first/src/main/java/App.java:2"]


def test_maven_reachability_limits_pattern_variables_to_the_matching_branch():
    source = SourceFile(Path("App.java"), """import example.vendor.Client;
class App {
  void test(Object value) {
    if (value instanceof Local Client) { Client.sample(); }
    else { Client.sample(); }
    if (!(value instanceof Local Client)) { Client.sample(); }
    else { Client.sample(); }
  }
}""")
    result = reachability([source], "Maven", "example:client", ["example.vendor.Client#sample"])
    assert result.locations == ["App.java:5", "App.java:6"]


def test_maven_reachability_keeps_pattern_variables_after_an_abrupt_branch():
    source = SourceFile(Path("App.java"), """import example.vendor.Client;
class App {
  void eligible(Object value) {
    if (!(value instanceof Local Client)) { return; /* unmatched */ }
    Client.sample();
  }
  void alternate(Object value) {
    if (value instanceof Local Client) {} else { throw new IllegalArgumentException(); }
    Client.sample();
  }
  void unrelated(Object value, boolean stop) {
    if (!(value instanceof Local Client)) { if (stop) return; }
    Client.sample();
  }
  void opposite(Object value) {
    if (value instanceof Local Client) return;
    Client.sample();
  }
}""")
    result = reachability([source], "Maven", "example:client", ["example.vendor.Client#sample"])
    assert result.locations == ["App.java:13", "App.java:17"]


def test_maven_reachability_resolves_qualified_nested_type_imports():
    source = SourceFile(Path("App.java"), """import example.vendor.Outer;
class App {
  void run() { Outer /* comment */ . Inner.sample(); }
  void qualified() { example . vendor.Outer.Inner.sample(); }
  void shadowed(Local Outer) { Outer.Inner.sample(); }
}""")
    result = reachability([source], "Maven", "example:client", ["example.vendor.Outer.Inner#sample"])
    assert result.locations == ["App.java:3", "App.java:4"]
    local = SourceFile(Path("Outer.java"), "package example.vendor; public class Outer { public static class Inner { public static void sample() {} } }")
    result = reachability([source, local], "Maven", "example:client", ["example.vendor.Outer.Inner#sample"])
    assert result.status == "no_evidence"


def test_maven_reachability_limits_resource_variables_to_the_try():
    source = SourceFile(Path("App.java"), """import example.vendor.Client;
class App {
  void run() {
    try (Local first = Client.sample();
         Local Client = init();
         Local last = Client.sample()) {
      Client.sample();
    } catch (Exception caught) {
      Client.sample();
    } finally {
      Client.sample();
    }
  }
}""")
    result = reachability([source], "Maven", "example:client", ["example.vendor.Client#sample"])
    assert result.locations == ["App.java:11", "App.java:4", "App.java:9"]


def test_maven_reachability_obeys_package_access_for_inherited_receivers():
    sources = [
        SourceFile(Path("p/Base.java"), """package p;
import example.vendor.Client;
public class Base { Local Client; }
class SamePackage extends Base { void run() { Client.sample(); } }
class BackInPackage extends q.OtherPackage { void run() { Client.sample(); } }
"""),
        SourceFile(Path("q/OtherPackage.java"), """package q;
import example.vendor.Client;
public class OtherPackage extends p.Base { void run() { Client.sample(); } }
class OtherChild extends p.ProtectedBase { void run() { Client.sample(); } }
"""),
        SourceFile(Path("p/ProtectedBase.java"), "package p; public class ProtectedBase { protected Local Client; }"),
    ]
    result = reachability(sources, "Maven", "example:client", ["example.vendor.Client#sample"])
    assert result.locations == ["p/Base.java:5", "q/OtherPackage.java:3"]


def test_java_inheritance_shadows_maven_receivers_and_unknown_imports_remain_open():
    source = SourceFile(Path("App.java"), """import example.vendor.Client;
import static example.vendor.Client.sample;
import static other.vendor.Library.sample;
class Parent { Local Client; }
class Child extends Parent { void run() { Client.sample(); } }
class Known { void run() { Client.sample(); } }
class Unknown extends external.Parent { void run() { Client.sample(); } }
class Ambiguous { void run() { sample(); } }
""")
    ambiguous = SourceFile(Path("Other.java"), """import static example.vendor.Client.sample;
import static other.vendor.Library.sample;
class Ambiguous { void run() { sample(); } }""")
    result = reachability([source], "Maven", "example:client", ["example.vendor.Client#sample"])
    assert result.status == "reachable" and result.locations == ["App.java:6"]
    result = reachability([ambiguous], "Maven", "example:client", ["example.vendor.Client#sample"])
    assert result.status == "undetermined"


def test_openvex_statuses_and_human_decisions(tmp_path: Path):
    project, db = _project(tmp_path, "import yaml\n\ndef read(text):\n    return yaml.load(text)\n")
    base = ["deps", str(project), "--advisory-db", str(db), "--format", "openvex", "--timestamp", "2026-10-12T00:00:00Z"]
    result = runner.invoke(app, base)
    doc = json.loads(result.stdout)
    assert doc["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert _statuses(result) == {"GHSA-yaml-load": "affected", "GHSA-req": "under_investigation"}
    decisions = tmp_path / "vex.json"
    decisions.write_text(json.dumps([{"vulnerability": "GHSA-req", "product": "pkg:pypi/requests@2.0", "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path", "impact_statement": "프록시 기능을 쓰지 않는다", "author": "보안팀"}]), encoding="utf-8")
    assert _statuses(runner.invoke(app, [*base, "--vex-decisions", str(decisions)]))["GHSA-req"] == "not_affected"
    decisions.write_text(json.dumps([{"vulnerability": "GHSA-req", "product": "pkg:pypi/requests@2.0", "status": "not_affected", "justification": "looks fine", "impact_statement": "x", "author": "y"}]), encoding="utf-8")
    assert runner.invoke(app, [*base, "--vex-decisions", str(decisions)]).exit_code == 2
