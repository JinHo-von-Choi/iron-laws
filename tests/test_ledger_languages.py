"""
근거 장부의 Java·JavaScript·TypeScript 확장: 위험 호출마다 지점을 만들고, 확신이 없으면 '확인 못 함'으로 남긴다
작성자: 최진호
작성일: 2026-10-26
"""

from pathlib import Path

import pytest

from iron_laws.core.scanner import AuditScanner

JAVA = """import java.sql.*;
import javax.servlet.http.*;
public class Svc {
  public void a(HttpServletRequest request, Connection conn) throws Exception {
    conn.createStatement().executeQuery("SELECT * FROM t WHERE id = '" + request.getParameter("id") + "'");
  }
  public void b(Connection conn) throws Exception {
    conn.createStatement().executeQuery("SELECT * FROM t");
  }
  public void c(Connection conn, String name) throws Exception {
    conn.createStatement().executeQuery("SELECT * FROM t WHERE n = '" + name + "'");
  }
  public void d(Connection conn) throws Exception {
    int n = 3;
    String v = (n > 5) ? System.getenv("X") : "fixed";
    conn.createStatement().executeQuery("SELECT * FROM t WHERE n = '" + v + "'");
  }
}
"""

JS = """const express = require('express')
const fs = require('fs')
const app = express()
app.get('/a', (req, res) => {
  db.query('SELECT * FROM t WHERE id = ' + req.query.id)
  fs.readFile('/srv/data/' + req.query.f, () => {})
  config.get('server.port')
})
"""


def points(tmp_path: Path, name: str, code: str) -> dict[int, tuple[str, str, str]]:
    (tmp_path / name).write_text(code, encoding="utf-8")
    ledger = AuditScanner(tmp_path).scan().coverage_ledger
    return {p.line: (p.family, p.state, p.evidence_kind) for p in ledger.points}


def test_java_points_are_classified(tmp_path):
    found = points(tmp_path, "Svc.java", JAVA)
    assert found[5] == ("sql", "evidence_met", "finding")
    assert found[8] == ("sql", "evidence_met", "closed_value")
    assert found[11][:2] == ("sql", "unresolved")  # 매개변수 값은 출처를 확정하지 못한다
    assert found[16] == ("sql", "evidence_met", "closed_value")  # 상수 조건이라 환경변수 갈래는 실행되지 않는다


def test_java_static_helper_retains_input_evidence(tmp_path):
    package = tmp_path / "demo" / "text"
    package.mkdir(parents=True)
    (package / "Labels.java").write_text("""package demo.text;
public class Labels {
  public static String prefix(String name) {
    String label = null;
    if (Boolean.getBoolean("longLabels")) label = "long-" + name;
    else label = "short-" + name;
    return label;
  }
  public static String changed(String name) {
    name = System.getProperty("label.name");
    return name;
  }
}
""", encoding="utf-8")
    (tmp_path / "Query.java").write_text("""class Query {
  void fetch(java.sql.Statement statement, String supplied) throws Exception {
    statement.executeQuery("SELECT 1 WHERE label = " + demo.text.Labels.prefix("fixed"));
    statement.executeQuery("SELECT 1 WHERE label = " + demo.text.Labels.prefix(supplied));
    statement.executeQuery("SELECT 1 WHERE label = " + demo.text.Labels.changed("fixed"));
  }
}
""", encoding="utf-8")
    report = AuditScanner(tmp_path).scan()
    rows = {point.line: point for point in report.coverage_ledger.points if point.family == "sql"}
    assert (rows[3].state, rows[3].evidence_kind) == ("evidence_met", "closed_value")
    assert rows[4].state == rows[5].state == "unresolved"


def test_java_inherited_static_overload_does_not_prove_a_literal(tmp_path):
    package = tmp_path / "demo"
    package.mkdir()
    (package / "Labels.java").write_text("""package demo;
class Defaults {
  static String label(String value) { return System.getProperty("label.name"); }
}
public class Labels extends Defaults {
  public static String label(Object value) { return "fixed"; }
}
""", encoding="utf-8")
    found = points(tmp_path, "Query.java", """class Query {
  void show(java.sql.Statement statement) throws Exception {
    statement.executeQuery("SELECT 1 WHERE label = " + demo.Labels.label("fixed"));
  }
}
""")
    assert found[3][:2] == ("sql", "unresolved")


def test_java_ledger_proves_array_values_only_before_they_escape(tmp_path):
    code = """class Commands {
  void local(Runtime runtime) throws Exception {
    String[] args = new String[]{"echo", "ready"};
    runtime.exec(args);
  }
  void shared(Runtime runtime, String supplied) throws Exception {
    String[] args = new String[]{"echo", "ready"};
    String[] alias = args;
    alias[1] = supplied;
    runtime.exec(args);
  }
  void repeat(Runtime runtime, String supplied) throws Exception {
    String[] args = new String[]{"echo", "ready"};
    for (int i = 0; i < 2; i++) {
      runtime.exec(args);
      args[1] = supplied;
    }
  }
  void captured(Runtime runtime, String supplied) throws Exception {
    String[] args = new String[]{"echo", "ready"};
    new Object() {
      void overwrite() { args[1] = supplied; }
    }.overwrite();
    runtime.exec(args);
  }
  void branch(Runtime runtime, String supplied, boolean marker) throws Exception {
    String[] args = marker ? new String[]{"echo", "first"} : new String[]{"echo", "second"};
    String[] alias = args;
    alias[1] = supplied;
    runtime.exec(args);
  }
  void alias(Runtime runtime, String supplied) throws Exception {
    String[] original = new String[]{"echo", "ready"};
    var args = original;
    args[1] = supplied;
    runtime.exec(args);
  }
}
"""
    found = points(tmp_path, "Commands.java", code)
    assert found[4] == ("command", "evidence_met", "closed_value")
    assert found[10][:2] == ("command", "unresolved")
    assert found[15][:2] == ("command", "unresolved")
    assert found[24][:2] == ("command", "unresolved")
    assert found[30][:2] == ("command", "unresolved")
    assert found[36][:2] == ("command", "unresolved")


def test_java_map_literal_survives_reading_another_key(tmp_path):
    code = """class Queries {
  void fetch(java.sql.Statement statement, String supplied) throws Exception {
    java.util.HashMap<String, String> labels = new java.util.HashMap<>();
    labels.put("fixed", "manual");
    labels.put("supplied", supplied);
    String label = labels.get("supplied");
    label = labels.get("fixed");
    statement.executeQuery("SELECT 1 WHERE label = " + label);
  }
}
"""
    found = points(tmp_path, "Queries.java", code)
    assert found[8] == ("sql", "evidence_met", "closed_value")


def test_java_jdk_path_factory_tracks_its_arguments(tmp_path):
    code = """import java.nio.file.Files;
import java.nio.file.Paths;
class Documents {
  void read(String supplied) throws Exception {
    Files.readString(java.nio.file.Path.of("manual.txt"));
    Files.readString(Paths.get("docs", "manual.txt"));
    Files.readString(Paths.get("docs", supplied));
    Files.readString(LocalPaths.get("manual.txt"));
    new java.io.FileInputStream(new java.io.File("manual.txt"));
  }
}
class LocalPaths {
  static java.nio.file.Path get(String name) {
    return Paths.get(System.getProperty("documentation.dir"), name);
  }
}
"""
    found = points(tmp_path, "Documents.java", code)
    assert found[5] == found[6] == ("path", "evidence_met", "closed_value")
    assert found[7][:2] == found[8][:2] == ("path", "unresolved")
    assert found[9] == ("path", "evidence_met", "closed_value")


def test_java_ledger_follows_named_path_constants_and_file_to_path(tmp_path):
    package = tmp_path / "docs"
    package.mkdir()
    (package / "Defaults.java").write_text("""package docs;
public class Defaults {
  public static final String MANUAL = "manual.txt";
  public static final String GUIDE = docs.Defaults.MANUAL + ".copy";
  public static String mutable = "manual.txt";
  public static final String runtime = System.getProperty("docs.file");
}
""", encoding="utf-8")
    code = """import docs.Defaults;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
class Documents {
  void read(String supplied) throws Exception {
    Files.readString(Path.of(docs.Defaults.GUIDE));
    File manual = new File(Defaults.MANUAL);
    Files.readString(manual.toPath());
    Files.readString(new java.io.File(Defaults.MANUAL).toPath());
    Files.readString(Path.of(Defaults.mutable));
    Files.readString(new File(Defaults.runtime).toPath());
    Files.readString(new File(supplied).toPath());
  }
  void decide(File file, boolean useManual) throws Exception {
    if (useManual) file = new File("manual.txt");
    Files.readString(file.toPath());
    Files.readString(Path.of(LocalDefaults.MANUAL));
  }
}
class LocalDefaults { static final String MANUAL = "manual.txt"; }
enum Selector {
  Path;
  java.nio.file.Path of(String hint) { return java.nio.file.Path.of(System.getProperty(hint)); }
  void choose() throws Exception {
    Files.readString(Path.of("docs.file"));
  }
}
"""
    found = points(tmp_path, "Documents.java", code)
    assert all(found[line] == ("path", "evidence_met", "closed_value") for line in (7, 9, 10, 18))
    assert all(found[line][:2] == ("path", "unresolved") for line in (11, 12, 13, 17, 26))


def test_java_path_helper_keeps_static_and_inherited_instance_calls_distinct(tmp_path):
    package = tmp_path / "docs"
    package.mkdir()
    (package / "Defaults.java").write_text("""package docs;
public class Defaults {
  static final String MANUAL = "manual.txt";
  public static String getPath() { return docs.Defaults.MANUAL; }
}
""", encoding="utf-8")
    found = points(tmp_path, "Documents.java", """import docs.Defaults;
import java.nio.file.Files;
import java.nio.file.Path;
class Documents {
  void read() throws Exception { Object marker = new Object() { Object Defaults; }; Files.readString(Path.of(Defaults.getPath())); }
}
class Parent {
  protected final Settings Defaults = new Settings();
}
class Settings {
  String getPath() { return System.getProperty("docs.path"); }
}
class Reader extends Parent {
  void read() throws Exception { Files.readString(Path.of(Defaults.getPath())); }
}
""")
    assert found[5] == ("path", "evidence_met", "closed_value")
    assert found[14][:2] == ("path", "unresolved")


def test_java_path_access_uses_jdk_file_receivers_and_rename_targets(tmp_path):
    found = points(tmp_path, "Documents.java", """import java.io.File;
class Documents {
  void update(jakarta.servlet.http.HttpServletRequest incoming) throws Exception {
    var manual = new File("manual.txt");
    manual.createNewFile();
    var selected = new File(incoming.getParameter("document"));
    var alias = selected;
    alias.delete();
    manual.renameTo(new File(incoming.getParameter("destination")));
    new java.io.File("archive").mkdir();
    var collection = new java.util.ArrayList<String>();
    collection.size();
    var draft = new Draft();
    draft.delete();
  }
}
class Draft { void delete() {} }
""")
    assert found[5] == found[10] == ("path", "evidence_met", "closed_value")
    assert found[8] == found[9] == ("path", "evidence_met", "finding")
    assert 12 not in found and 14 not in found


def test_javascript_points_skip_non_database_calls(tmp_path):
    found = points(tmp_path, "app.js", JS)
    assert found[5][:2] == ("sql", "evidence_met") and found[6][0] == "path"
    assert 4 not in found and 7 not in found  # 라우터 app.get, 설정 config.get은 SQL 지점이 아니다


def test_java_file_path_checks_survive_the_file_constructor(tmp_path):
    (tmp_path / "Documents.java").write_text("""import java.io.File;
import java.nio.file.*;
class Documents {
  private File output;
  void update(String base, jakarta.servlet.http.HttpServletRequest incoming) throws Exception {
    String target = incoming.getParameter("document");
    if (!new File(target).getCanonicalPath().startsWith(new File(base).getCanonicalPath())) {
      throw new IllegalArgumentException();
    }
    var file = new File(target);
    file.delete();
    target = incoming.getParameter("other");
    new File(target).delete();
    Files.readString(Paths.get("manual.txt"));
  }
  void fromParameter(File input) { input.delete(); }
  void fromField() { this.output.delete(); }
}
""", encoding="utf-8")
    report = AuditScanner(tmp_path).scan()
    detections = {(item.line_number, item.confidence.value) for item in report.violations if item.rule_id == "IL-502"}
    assert (11, "CONFIRMED") in detections
    assert (13, "CONFIRMED") in detections
    path_points = {point.line: point for point in report.coverage_ledger.points if point.family == "path"}
    assert path_points[14].evidence_kind == "closed_value"
    assert path_points[16].state == path_points[17].state == "unresolved"


def test_java_file_child_normalization_cannot_guard_an_untrusted_parent(tmp_path):
    (tmp_path / "Documents.java").write_text("""import java.io.File;
import org.apache.commons.io.FilenameUtils;
class Documents {
  void update(jakarta.servlet.http.HttpServletRequest request) throws Exception {
    String child = FilenameUtils.normalize(request.getParameter("document"));
    if (child == null) { throw new IllegalArgumentException(); }
    File local = new File(new File("approved"), child);
    File alias = local;
    alias.mkdirs();
    new File(request.getParameter("folder"), child).mkdirs();
  }
}
""", encoding="utf-8")
    report = AuditScanner(tmp_path).scan()
    detections = {(item.line_number, item.confidence.value) for item in report.violations if item.rule_id == "IL-502"}
    assert all(line != 9 for line, _ in detections)
    assert (10, "CONFIRMED") in detections


@pytest.mark.parametrize("helper", ["aaa", "zzz"])
def test_the_state_does_not_depend_on_file_name_order(tmp_path: Path, helper: str):
    """도우미 함수가 든 파일이 호출하는 파일보다 앞에 오든 뒤에 오든 같은 호출은 같은 판정을 받는다"""
    (tmp_path / f"{helper}.py").write_text("def wrap(cmd):\n    return cmd\n")
    (tmp_path / "main.py").write_text(f"import os\nfrom {helper} import wrap\n\n\ndef go():\n    os.system(wrap('ls'))\n")
    points = AuditScanner(tmp_path).scan().coverage_ledger.points
    assert [(p.callee, p.state) for p in points] == [("os.system", "evidence_met")]
