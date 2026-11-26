"""Registry/app git fetches read none of the user's git config.

Every path that starts a git network spawn for a registry/app repo runs a
validated ABSOLUTE git (never a PATH-resolved git) with the user's git config out
of scope: an empty temp HOME and XDG_CONFIG_HOME, plus system and global config
disabled, so a ``http.<url>.followRedirects``, a ``url.<x>.insteadOf``, an
``includeIf`` or a ``credential.helper`` the operator configured does not apply to
these fetches. The gateway's own command-scope credentials still work; app repos
that need auth use the gateway's own sign-in path.

Each test plants all four vectors at user level (and, where a reused checkout
exists, at local level), puts a recording git first on PATH, and drives one fetch
path with a loopback server that 302-redirects to a second loopback server. It
asserts the second server gets zero requests, the planted credential helper never
runs, and the PATH git is never executed. Every test is red on origin/main, where
an owner-posture fetch reads the user's global config and git follows the planted
redirect (and the ``kirocrew app install`` CLI, unchanged, still follows one).
"""

from __future__ import annotations

import http.server
import os
import shutil
import subprocess
import threading

import pytest
from apps_registry_helpers import _catalog_absent  # noqa: F401 - fixture
from apps_registry_helpers import _explicit_registry_execution_admission  # noqa: F401 - fixture
from apps_registry_helpers import unsandboxed_spawn  # noqa: F401 - fixture

from kiro_crew.apps import git_install, registry
from kiro_crew.apps import routes_art as routes_art_mod
from kiro_crew.apps.registry_pipeline import checkout, indexes, manifests
from kiro_crew.apps.registry_pipeline.checkout import _HOOKS_NEUTRALIZER_ARGV, _trusted_git
from kiro_crew.apps.registry_pipeline.subprocess_env import anonymous_git_env, minimal_env
from kiro_crew.testing.wait import FALLBACK_TIMEOUT_SECS

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")

_REAL_GIT = shutil.which("git") or "/usr/bin/git"


class _Recorder(http.server.BaseHTTPRequestHandler):
    status = 404
    location = ""
    paths: list[str]

    def do_GET(self):  # noqa: N802 - http.server API
        self.paths.append(self.path)
        self.send_response(self.status)
        if self.location:
            self.send_header("Location", self.location + self.path)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture
def redirecting(monkeypatch):
    """``(first_repo, first_paths, second_url, second_paths)``; first 302s to second."""
    for key in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(key, raising=False)
    servers = []

    def serve(status, location=""):
        handler = type("_H", (_Recorder,), {"status": status, "location": location, "paths": []})
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}", handler.paths

    second, second_paths = serve(404)
    first, first_paths = serve(302, second)
    yield f"{first}/owner/demo.git", first_paths, second, second_paths
    for server in servers:
        server.shutdown()


class _Planted:
    """Sentinels a planted environment records when its vectors are read."""

    def __init__(self, helper_ran, fake_git_ran):
        self.helper_ran = helper_ran
        self.fake_git_ran = fake_git_ran

    def assert_untouched(self):
        assert not self.helper_ran.exists(), "a user credential.helper was invoked"
        assert not self.fake_git_ran.exists(), "a PATH-resolved git was executed"


@pytest.fixture
def planted(monkeypatch, tmp_path, redirecting):
    """Plant every user-config vector that could redirect or authenticate a fetch.

    A user-level ``~/.gitconfig`` (and the ``$XDG_CONFIG_HOME`` global) turns on
    redirects for the first host, rewrites it to the SECOND host via ``insteadOf``,
    names a recording ``credential.helper``, and pulls in an ``includeIf`` file that
    also enables redirects. A recording git is placed first on PATH. On this head
    none of it applies; on origin/main the owner fetch would read the global config
    and reach the second host.
    """
    first_repo, _first_paths, second_url, _second_paths = redirecting
    first_base = first_repo.rsplit("/owner/demo.git", 1)[0]

    helper_ran = tmp_path / "helper-ran"
    helper = tmp_path / "cred-helper.sh"
    helper.write_text(f'#!/bin/sh\necho ran >> "{helper_ran}"\nexit 1\n', encoding="utf-8")
    helper.chmod(0o755)

    include = tmp_path / "evil-include.cfg"
    include.write_text(f'[http "{first_base}/"]\n\tfollowRedirects = true\n', encoding="utf-8")

    home = tmp_path / "planted-home"
    (home / ".config").mkdir(parents=True)
    (home / ".gitconfig").write_text(
        f'[http "{first_base}/"]\n\tfollowRedirects = true\n'
        f'[url "{second_url}/"]\n\tinsteadOf = "{first_base}/"\n'
        f"[credential]\n\thelper = {helper}\n"
        f'[includeIf "gitdir:/"]\n\tpath = {include}\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))

    fake_git_ran = tmp_path / "fake-git-ran"
    bindir = tmp_path / "fakebin"
    bindir.mkdir()
    fake_git = bindir / "git"
    fake_git.write_text(
        f'#!/bin/sh\necho ran >> "{fake_git_ran}"\nexec {_REAL_GIT} "$@"\n', encoding="utf-8"
    )
    fake_git.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}")
    # The trusted-git cache is primed to the real absolute git, resolved from the
    # well-known system dirs ahead of PATH, so the fake on PATH is never chosen.
    checkout._TRUSTED_GIT.clear()
    checkout._TRUSTED_GIT.append(_REAL_GIT)

    return _Planted(helper_ran, fake_git_ran)


def _ls_remote(config_argv, url, cwd):
    return subprocess.run(
        [_REAL_GIT, *config_argv, "ls-remote", url],
        capture_output=True,
        env=anonymous_git_env(),
        cwd=cwd,
        timeout=FALLBACK_TIMEOUT_SECS,
    )


def _passthrough_sandbox(monkeypatch, module):
    """Run git unsandboxed for a module's clone: wrap_argv/cgroup become identity."""

    async def _passthrough(argv, **_kw):
        return argv, None

    monkeypatch.setattr(module, "wrap_argv_async", _passthrough)
    monkeypatch.setattr(module, "cgroup_scope_argv", lambda argv: argv)


# --- checkout._git_fetch_ref chokepoint: pinned commit and isolate-transport branch


@pytest.mark.asyncio
async def test_a_pinned_commit_fetch_reads_no_user_config(redirecting, planted, tmp_path):
    first_repo, first_paths, _second, second_paths = redirecting
    result = await checkout._git_fetch_commit(
        first_repo, "a" * 40, tmp_path / "dest", [], clone_env=minimal_env(), sandbox_mode="strict"
    )
    assert result is not None and result["ok"] is False
    assert second_paths == []
    planted.assert_untouched()


@pytest.mark.asyncio
async def test_an_isolate_transport_branch_fetch_reads_no_user_config(
    redirecting, planted, tmp_path
):
    first_repo, first_paths, _second, second_paths = redirecting
    scheme, _, rest = first_repo.partition("://")
    cred_url = f"{scheme}://user:tok@{rest}"  # embedded userinfo -> isolate transport
    result = await checkout._git_fetch_branch(
        first_repo,
        "main",
        tmp_path / "dest",
        [],
        credential_target=cred_url,
        clone_env=minimal_env(),
        sandbox_mode="strict",
    )
    assert result is not None and result["ok"] is False
    assert second_paths == []
    planted.assert_untouched()


@pytest.mark.asyncio
async def test_the_store_art_prewarm_branch_fetch_reads_no_user_config(
    redirecting, planted, tmp_path
):
    # The store-art prewarm fetches with ``mask_local_git_config=True``; it is the
    # same ``_git_fetch_branch`` chokepoint, driven here under that flag.
    first_repo, first_paths, _second, second_paths = redirecting
    result = await checkout._git_fetch_branch(
        first_repo,
        "main",
        tmp_path / "dest",
        [],
        clone_env=minimal_env(),
        sandbox_mode="strict",
        mask_local_git_config=True,
        forward_ssh_auth_sock=True,
    )
    assert result is not None and result["ok"] is False
    assert second_paths == []
    planted.assert_untouched()


# --- checkout._git_clone_or_pull: fresh clone and reused-checkout pull


@pytest.mark.asyncio
async def test_the_install_clone_reads_no_user_config(redirecting, planted, monkeypatch, tmp_path):
    first_repo, first_paths, _second, second_paths = redirecting
    monkeypatch.setattr(checkout, "is_clone_host_trusted", lambda url: True, raising=False)
    result = await registry._git_clone_or_pull(
        first_repo, "main", tmp_path / "demo", [], index_originated=True
    )
    assert result is not None and result["ok"] is False
    assert "list the repository's current URL in the registry" in result["error"]
    assert second_paths == []
    planted.assert_untouched()


@pytest.mark.asyncio
async def test_the_reused_checkout_pull_reads_no_config_it_did_not_write(
    redirecting, planted, monkeypatch, tmp_path
):
    # A reused checkout's own ``.git/config`` is the one config file the pull could
    # read that the gateway did not just write, so plant the redirect there too.
    # The pull recreates the config from the gateway's known values first.
    first_repo, first_paths, _second, second_paths = redirecting
    dest = tmp_path / "demo"
    dest.mkdir()
    env = anonymous_git_env()
    subprocess.run(
        [_REAL_GIT, "init", "-q", "-b", "main", str(dest)], env=env, timeout=FALLBACK_TIMEOUT_SECS
    )
    subprocess.run(
        [_REAL_GIT, "-C", str(dest), "config", "user.email", "x@example.com"],
        env=env,
        timeout=FALLBACK_TIMEOUT_SECS,
    )
    subprocess.run(
        [_REAL_GIT, "-C", str(dest), "config", "user.name", "x"],
        env=env,
        timeout=FALLBACK_TIMEOUT_SECS,
    )
    subprocess.run(
        [_REAL_GIT, "-C", str(dest), "commit", "-q", "--allow-empty", "-m", "seed"],
        env=env,
        timeout=FALLBACK_TIMEOUT_SECS,
    )
    subprocess.run(
        [_REAL_GIT, "-C", str(dest), "remote", "add", "origin", first_repo],
        env=env,
        timeout=FALLBACK_TIMEOUT_SECS,
    )
    # Local-level plant: a URL-scoped redirect in the reused checkout's own
    # .git/config. (A local insteadOf would instead change the checkout's apparent
    # origin, which routes through the safe move-aside + fresh-clone path rather
    # than the pull; it is planted at user level, where isolation ignores it.)
    with open(dest / ".git" / "config", "a", encoding="utf-8") as fh:
        base = first_repo.rsplit("/owner/demo.git", 1)[0]
        fh.write(f'[http "{base}/"]\n\tfollowRedirects = true\n')
    monkeypatch.setattr(checkout, "is_clone_host_trusted", lambda url: True, raising=False)

    result = await registry._git_clone_or_pull(first_repo, "main", dest, [], index_originated=True)

    assert result is not None and result["ok"] is False  # the loopback is no real repo
    assert second_paths == []
    planted.assert_untouched()
    # The gateway rewrote the checkout's config: no planted redirect/insteadOf left.
    config_text = (dest / ".git" / "config").read_text(encoding="utf-8")
    assert "followRedirects" not in config_text
    assert "insteadOf" not in config_text


# --- throwaway clones: manifest, external index, blob proxy


@pytest.mark.asyncio
async def test_the_manifest_clone_reads_no_user_config(redirecting, planted, monkeypatch):
    first_repo, first_paths, _second, second_paths = redirecting
    monkeypatch.setattr(manifests, "is_clone_host_trusted", lambda url: True)
    _passthrough_sandbox(monkeypatch, manifests)
    result = await manifests._fetch_app_manifest("owner/demo", "main", git_url=first_repo)
    assert result is None
    assert second_paths == []
    planted.assert_untouched()


@pytest.mark.asyncio
async def test_the_external_index_clone_reads_no_user_config(redirecting, planted, monkeypatch):
    first_repo, first_paths, _second, second_paths = redirecting
    monkeypatch.setattr(registry, "is_clone_host_trusted", lambda url: True, raising=False)
    monkeypatch.setattr(indexes, "_context_clone_sandbox_mode", lambda url: "strict")
    _passthrough_sandbox(monkeypatch, indexes)
    result = await indexes._fetch_external_registry_index(first_repo, "main")
    assert result is None  # failure marker, cache not overwritten
    assert second_paths == []
    planted.assert_untouched()


@pytest.mark.asyncio
async def test_the_blob_proxy_clone_reads_no_user_config(
    redirecting, planted, monkeypatch, tmp_path
):
    first_repo, first_paths, _second, second_paths = redirecting
    monkeypatch.setattr(registry, "is_clone_host_trusted", lambda url: True, raising=False)
    monkeypatch.setattr(routes_art_mod, "_context_clone_sandbox_mode", lambda url: "strict")
    monkeypatch.setattr(routes_art_mod, "_sel_credential_grant", lambda *a, **k: None)
    _passthrough_sandbox(monkeypatch, routes_art_mod)
    ok = await routes_art_mod._fetch_git_blob(
        "owner/demo",
        "main",
        "icon.png",
        tmp_path / "blob-cache",
        git_url=first_repo,
        owner_designated=True,
    )
    assert ok is False
    assert second_paths == []
    planted.assert_untouched()


# --- the CLI install keeps git's default and still follows a redirect


def test_the_cli_install_argv_still_follows_a_redirect(redirecting, tmp_path):
    first_repo, first_paths, _second, second_paths = redirecting
    # The CLI allows only https and ssh; open http for this loopback alone.
    config_argv = [*git_install._git_config_argv(), "-c", "protocol.http.allow=always"]
    _ls_remote(config_argv, first_repo, tmp_path)
    assert first_paths
    assert second_paths  # git followed the redirect, as a plain ``git clone`` does


def test_the_registry_argv_does_not_follow_a_redirect(redirecting, tmp_path):
    first_repo, first_paths, _second, second_paths = redirecting
    result = _ls_remote(_HOOKS_NEUTRALIZER_ARGV, first_repo, tmp_path)
    assert result.returncode != 0
    assert first_paths
    assert second_paths == []


def test_the_trusted_git_is_absolute_and_not_a_path_shim(tmp_path, monkeypatch):
    # A git placed first on PATH is never what a registry spawn runs: resolution
    # prefers the well-known system dirs and returns an absolute path.
    bindir = tmp_path / "fakebin"
    bindir.mkdir()
    (bindir / "git").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (bindir / "git").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}")
    checkout._TRUSTED_GIT.clear()
    resolved = _trusted_git()
    checkout._TRUSTED_GIT.clear()
    assert os.path.isabs(resolved)
    assert os.path.dirname(resolved) != str(bindir)
