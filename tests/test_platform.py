"""Tests for supported-platform checks (#58)."""

import sys

import pytest

from core import platform as ag_platform


def test_require_posix_locking_returns_fcntl_on_posix():
    mod = ag_platform.require_posix_locking()
    assert hasattr(mod, "flock")


def test_require_posix_locking_refuses_win32(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    with pytest.raises(RuntimeError, match="Linux or macOS"):
        ag_platform.require_posix_locking()


def test_require_posix_locking_refuses_missing_fcntl(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    real_import = __import__

    def fake_import(name, *args, **kwargs):
        if name == "fcntl":
            raise ImportError("No module named 'fcntl'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr("builtins.__import__", fake_import)
    with pytest.raises(RuntimeError, match="Windows is not supported"):
        ag_platform.require_posix_locking()
