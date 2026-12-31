"""DEP008 precision for shared uv workspace lockfiles."""

import json
import pytest

from remmap.scanners.deps import scan_deps


@pytest.mark.parametrize("members,excluded,locked,has_lock,expected", [
    (["itk"], [], ["itk"], True, False),
    (["packages/*"], [], ["packages/itk"], True, False),
    (["other"], [], ["itk"], True, True),
    (["itk"], ["itk"], [], True, True),
    (["itk"], [], [], True, True),
    (["itk"], [], ["itk"], False, True),
    ([], [], ["itk"], True, True),
])
def test_uv_workspace(tmp_path, members, excluded, locked, has_lock, expected):
    (tmp_path / ".git").mkdir()
    rel = "packages/itk" if members == ["packages/*"] else "itk"
    member = tmp_path / rel
    member.mkdir(parents=True)
    (member / "pyproject.toml").write_text('[project]\nname = "itk"\nversion = "0.1.0"\ndependencies = ["fastapi"]\n')
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "root"\nversion = "0.1.0"\n'
        '[tool.uv.workspace]\nmembers = ' + json.dumps(members) +
        '\nexclude = ' + json.dumps(excluded) + '\n'
    )
    if has_lock:
        text = "version = 1\n"
        for item in locked:
            text += '\n[[package]]\nname = "itk"\nversion = "0.1.0"\nsource = { virtual = ' + json.dumps(item) + ' }\n'
        (tmp_path / "uv.lock").write_text(text)
    found = {f.target for f in scan_deps(tmp_path).findings if f.rule_id == "DEP008"}
    assert (rel + "/pyproject.toml" in found) == expected


def test_nested_repository_does_not_inherit_uv_lock(tmp_path):
    (tmp_path / ".git").mkdir()
    member = tmp_path / "itk"
    (member / ".git").mkdir(parents=True)
    (member / "pyproject.toml").write_text('[project]\nname = "itk"\nversion = "0.1.0"\ndependencies = ["fastapi"]\n')
    (tmp_path / "pyproject.toml").write_text('[tool.uv.workspace]\nmembers = ["itk"]\n')
    (tmp_path / "uv.lock").write_text('version = 1\n[[package]]\nname = "itk"\nversion = "0.1.0"\nsource = { editable = "itk" }\n')
    found = {f.target for f in scan_deps(tmp_path).findings if f.rule_id == "DEP008"}
    assert "itk/pyproject.toml" in found
