"""Tests for the config / binary discovery layer."""

from wraith.core.config import (
    ScanConfig,
    is_private_target,
    repo_root,
    templates_dir,
    wordlists_dir,
)


def test_repo_root_points_at_wraith():
    root = repo_root()
    assert root.name == "wraith"
    assert (root / "core").is_dir()
    assert (root / "templates").is_dir()


def test_default_dirs_exist():
    assert templates_dir().is_dir()
    assert wordlists_dir().is_dir()


def test_is_private_target_loopback():
    assert is_private_target("127.0.0.1")
    assert is_private_target("localhost")
    assert is_private_target("::1")
    assert is_private_target("http://127.0.0.1:8080")


def test_is_private_target_rfc1918():
    assert is_private_target("10.0.0.5")
    assert is_private_target("192.168.1.1")
    assert is_private_target("172.16.0.1")
    assert is_private_target("172.31.255.255")


def test_is_private_target_public():
    assert not is_private_target("example.com")
    assert not is_private_target("8.8.8.8")
    assert not is_private_target("1.1.1.1")


def test_scanconfig_threshold_normalization():
    cfg = ScanConfig(target="x", threshold="HIGH")
    assert cfg.normalized_threshold() == 85
    cfg = ScanConfig(target="x", threshold="medium")
    assert cfg.normalized_threshold() == 60
    cfg = ScanConfig(target="x", threshold="LOW")
    assert cfg.normalized_threshold() == 30
    cfg = ScanConfig(target="x", threshold="UNVERIFIED")
    assert cfg.normalized_threshold() == 0


def test_scanconfig_defaults():
    cfg = ScanConfig(target="example.com")
    assert cfg.modules == []
    assert cfg.confirm_target is False
    assert cfg.allow_private is False
    assert cfg.workers == 32
    assert cfg.timeout == 15.0
