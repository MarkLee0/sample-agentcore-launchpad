"""Startup settings: nothing that would serve an unbound or unsigned endpoint loads."""

import pytest

from launchpad_mcp import config

REQUIRED = {
    "LAUNCHPAD_MCP_PUBLIC_URL": "https://mcp.example.com",
    "LAUNCHPAD_MCP_CONSOLE_URL": "https://console.example.com",
    "LAUNCHPAD_MCP_ASSERTION_KEY_FILE": "/etc/launchpad-mcp/assertion.key",
    "LAUNCHPAD_MCP_ASSERTION_KID": "k1",
}


@pytest.fixture
def env(monkeypatch):
    for k, v in REQUIRED.items():
        monkeypatch.setenv(k, v)
    return monkeypatch


def test_defaults(env):
    s = config.load()
    assert s.public_url == "https://mcp.example.com"
    assert (s.access_token_ttl_s, s.refresh_token_ttl_s, s.pat_max_days) == (3600, 2592000, 90)


@pytest.mark.parametrize("name", sorted(REQUIRED))
def test_required(env, name):
    env.delenv(name)
    with pytest.raises(RuntimeError, match=name):
        config.load()


@pytest.mark.parametrize("url", ["http://mcp.example.com", "https://mcp.example.com/sub",
                                 "https://mcp.example.com?x=1", "mcp.example.com"])
def test_public_url_must_be_an_https_origin(env, url):
    env.setenv("LAUNCHPAD_MCP_PUBLIC_URL", url)
    with pytest.raises(RuntimeError, match="PUBLIC_URL"):
        config.load()


def test_loopback_http_and_trailing_slash(env):
    env.setenv("LAUNCHPAD_MCP_PUBLIC_URL", "http://127.0.0.1:8100/")
    assert config.load().public_url == "http://127.0.0.1:8100"


def test_ttls_are_configurable_and_pat_days_capped(env):
    env.setenv("LAUNCHPAD_MCP_ACCESS_TOKEN_TTL", "600")
    env.setenv("LAUNCHPAD_MCP_PAT_MAX_DAYS", "30")
    s = config.load()
    assert (s.access_token_ttl_s, s.pat_max_days) == (600, 30)
    env.setenv("LAUNCHPAD_MCP_PAT_MAX_DAYS", "91")
    with pytest.raises(RuntimeError, match="PAT_MAX_DAYS"):
        config.load()
    env.setenv("LAUNCHPAD_MCP_PAT_MAX_DAYS", "30")
    env.setenv("LAUNCHPAD_MCP_REFRESH_TOKEN_TTL", "0")
    with pytest.raises(RuntimeError, match="REFRESH_TOKEN_TTL"):
        config.load()


def test_dcr_limits_default_and_are_validated(env):
    s = config.load()
    assert (s.dcr_rate, s.dcr_max_clients, s.dcr_prune_days) == ((10, 600), 5000, 30)
    env.setenv("LAUNCHPAD_MCP_DCR_RATE", "5/60")
    env.setenv("LAUNCHPAD_MCP_DCR_MAX_CLIENTS", "100")
    env.setenv("LAUNCHPAD_MCP_DCR_PRUNE_DAYS", "7")
    s = config.load()
    assert (s.dcr_rate, s.dcr_max_clients, s.dcr_prune_days) == ((5, 60), 100, 7)
    for bad in ("10", "10/", "0/600", "10/0", "x/600", "-1/600"):
        env.setenv("LAUNCHPAD_MCP_DCR_RATE", bad)
        with pytest.raises(RuntimeError, match="DCR_RATE"):
            config.load()
    env.setenv("LAUNCHPAD_MCP_DCR_RATE", "5/60")
    env.setenv("LAUNCHPAD_MCP_DCR_MAX_CLIENTS", "0")
    with pytest.raises(RuntimeError, match="DCR_MAX_CLIENTS"):
        config.load()
