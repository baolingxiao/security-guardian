"""DEP-SLOP-001 part (b): dependency declared in package.json but absent from the lockfile."""
from conftest import scan, write


def test_declared_but_not_locked(tmp_path, policy):
    write(tmp_path, {"package.json": '{"name":"a","dependencies":{"react":"18.2.0","fast-json-sanitizr":"^1.0.0"}}',
                     "package-lock.json": '{"packages":{"node_modules/react":{"version":"18.2.0"}}}'})
    r = scan("scan-dependencies", tmp_path, policy)
    hits = [f for f in r.findings if f.rule_id == "DEP-SLOP-001"]
    assert hits and "fast-json-sanitizr" in hits[0].evidence and hits[0].status == "Needs Review"


def test_locked_dependency_not_reported(tmp_path, policy):
    write(tmp_path, {"package.json": '{"name":"a","dependencies":{"react":"18.2.0","local":"workspace:*"}}',
                     "package-lock.json": '{"packages":{"node_modules/react":{"version":"18.2.0"}}}'})
    r = scan("scan-dependencies", tmp_path, policy)
    assert not [f for f in r.findings if f.rule_id == "DEP-SLOP-001"]
