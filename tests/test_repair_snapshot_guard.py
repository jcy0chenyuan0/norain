"""文件修复只允许覆盖「它自己那份安装」。

2026-12-02 事故：安装包副本是非可编辑安装时存的（package_root 指向 site-packages），
之后改成 `pip install -e .`，程序实际在源码树里跑。一次故障触发 repair_files，把
12 天前的旧文件写回 site-packages，遮住可编辑安装，命令行退回 0.2.3，新字段
`[maintain] grace_seconds` 被当成未知字段拒绝。
"""

from pathlib import Path

import pytest

from norain import repair
from norain.paths import Paths


@pytest.fixture
def paths(tmp_path) -> Paths:
    home, state = tmp_path / "home", tmp_path / "state"
    home.mkdir()
    state.mkdir()
    return Paths.from_env({"NORAIN_HOME": str(home), "NORAIN_STATE": str(state)}, platform="posix")


@pytest.fixture
def fake_install(tmp_path, monkeypatch):
    """一套假的程序目录：norain/model.py，可直接当 package_root()。"""
    root = tmp_path / "site-packages"
    (root / "norain").mkdir(parents=True)
    (root / "norain" / "model.py").write_text("VERSION = 1\n", encoding="utf-8")
    monkeypatch.setattr(repair, "package_root", lambda: root)
    return root


def _snapshot(paths: Paths) -> dict:
    return repair.save_package(paths)


def test_editable_install_is_never_overwritten(paths, fake_install, monkeypatch):
    manifest = _snapshot(paths)
    (fake_install / "norain" / "model.py").unlink()          # 看上去「文件缺失」
    monkeypatch.setattr(repair, "_editable_install", lambda: True)

    found = repair.scan(paths)
    assert found["missing"] == [] and found["skipped"]
    assert "可编辑" in found["skipped"]

    rep = repair.repair_files(paths)
    assert rep.actions == []
    assert any("可编辑" in p for p in rep.problems)
    assert not (fake_install / "norain" / "model.py").exists()   # 没有被写回来
    assert manifest["package_root"] == str(fake_install)


def test_recorded_root_differs_from_running_root(paths, fake_install, monkeypatch):
    _snapshot(paths)
    (fake_install / "norain" / "model.py").unlink()
    other = fake_install.parent / "src"
    other.mkdir()
    monkeypatch.setattr(repair, "_editable_install", lambda: False)
    monkeypatch.setattr(repair, "package_root", lambda: other)

    found = repair.scan(paths)
    assert found["missing"] == [] and found["skipped"]
    assert str(fake_install) in found["skipped"] and str(other) in found["skipped"]

    rep = repair.repair_files(paths)
    assert rep.actions == []
    assert any("跳过文件修复" in p for p in rep.problems)
    assert not (fake_install / "norain" / "model.py").exists()


def test_same_root_restores_damaged_file(paths, fake_install, monkeypatch):
    _snapshot(paths)
    target = fake_install / "norain" / "model.py"
    target.write_text("VERSION = 999\n", encoding="utf-8")     # 损坏
    monkeypatch.setattr(repair, "_editable_install", lambda: False)

    assert repair.scan(paths)["damaged"] == ["norain/model.py"]
    rep = repair.repair_files(paths)
    assert rep.problems == []
    assert target.read_text(encoding="utf-8") == "VERSION = 1\n"
    assert repair.scan(paths)["damaged"] == []


def test_reload_refuses_foreign_snapshot(paths, fake_install, monkeypatch):
    _snapshot(paths)
    monkeypatch.setattr(repair, "_editable_install", lambda: True)

    with pytest.raises(Exception) as exc:      # NorainError，避免多 import 一个断言点
        repair.repair_reload(paths)
    assert "拒绝重载修复" in str(exc.value)
