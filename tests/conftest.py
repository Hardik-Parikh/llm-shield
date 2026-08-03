import importlib

import pytest


@pytest.fixture
def proxy_app(tmp_path, monkeypatch):
    """A fresh proxy app + store per test, isolated via LLMSHIELD_STORE."""
    store_path = tmp_path / "store.json"
    monkeypatch.setenv("LLMSHIELD_STORE", str(store_path))

    import llmshield.proxy.main as main_module

    importlib.reload(main_module)
    return main_module
