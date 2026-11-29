"""packaging/nginx-apply.sh (the root helper behind the dashboard's "install on nginx") against a fake nginx: it edits the right server blocks, keeps the
config valid or undoes the change, refuses anything the agent should not be able to ask for, and removes everything it added.
The script's fixed paths are pointed at a temp folder; the script itself is run unchanged otherwise. Needs a POSIX sh (Git Bash on Windows)."""
import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

SH = shutil.which("sh")
SCRIPT = (Path(__file__).resolve().parent.parent / "packaging" / "nginx-apply.sh").read_text()
pytestmark = pytest.mark.skipif(not SH, reason="needs a POSIX sh")

SITE = """server {
    listen 443 ssl;
    server_name www.example.com example.com;
    location / { proxy_pass http://127.0.0.1:8080; }
}
server {
    listen 80;
    server_name other.example.org;
}
"""
FAKE_NGINX = """#!/bin/sh
# -t fails while the file FAIL exists; reload is counted
case "$1" in
  -t) [ -e "$FAKE/FAIL" ] && { echo "nginx: [emerg] unknown directive in site.conf:3" >&2; exit 1; }
      for f in $(grep -RhoE 'include snippets/[^;]*' "$NGX" 2>/dev/null | sed 's/include //'); do [ -f "$NGX/$f" ] || { echo "nginx: [emerg] open() $f failed" >&2; exit 1; }; done; exit 0 ;;
  -V) [ -e "$FAKE/NOSUB" ] && echo "configure arguments: --with-http_ssl_module" >&2 || echo "configure arguments: --with-http_ssl_module --with-http_sub_module" >&2; exit 0 ;;
  -s) echo reload >> "$FAKE/reloads"; exit 0 ;;
esac
"""


@pytest.fixture
def box(tmp_path):
    p = lambda s: tmp_path.joinpath(s).as_posix()
    for d in ("nginx/conf.d", "d", "scratch", "bin"):
        (tmp_path / d).mkdir(parents=True)
    (tmp_path / "nginx/conf.d/site.conf").write_text(SITE)
    (tmp_path / "agent.env").write_text("CLOUDILY_BACKEND=https://api.cloudily.xyz/\n")
    nginx = tmp_path / "bin/nginx"
    nginx.write_text(FAKE_NGINX)
    nginx.chmod(nginx.stat().st_mode | stat.S_IEXEC)
    s = (SCRIPT.replace("/var/lib/cloudily/nginx", p("d")).replace("/etc/nginx", p("nginx")).replace("/run/cloudily-nginx", p("scratch/n"))
         .replace("/etc/cloudily/agent.env", p("agent.env")).replace("chown -h cloudily", "true"))
    script = tmp_path / "apply.sh"
    script.write_text(s, newline="\n")
    env = {**os.environ, "PATH": p("bin") + os.pathsep + os.environ["PATH"], "FAKE": p("."), "NGX": p("nginx")}

    def run(action="apply", key="site_key_123", domain="www.example.com", raw=None):
        (tmp_path / "d/request").write_text(raw if raw is not None else f"action={action}\nkey={key}\ndomain={domain}\n", newline="\n")
        subprocess.run([SH, p("apply.sh")], env=env, check=True, timeout=30)
        res = tmp_path / "d/result"
        return json.loads(res.read_text()) if res.exists() else None
    run.dir, run.conf = tmp_path, tmp_path / "nginx/conf.d/site.conf"
    return run


def test_apply_adds_snippet_and_include_to_the_right_block_then_remove_restores_everything(box):
    r = box()
    assert r["ok"] is True, r
    conf = box.conf.read_text()
    assert conf.count("include snippets/cloudily-cdn-site_key_123.conf;") == 1 and conf.index("include snippets") < conf.index("location /")   # first block only, not other.example.org
    snip = (box.dir / "nginx/snippets/cloudily-cdn-site_key_123.conf").read_text()
    assert 'data-site="site_key_123"' in snip and "https://api.cloudily.xyz/cdn/w.js" in snip and "cdn/sw.js" in snip   # address from agent.env, trailing slash dropped
    assert not (box.dir / "d/request").exists() and (box.dir / "reloads").read_text().count("reload") == 1
    assert box().get("ok") is True and box.conf.read_text().count("include snippets") == 1    # applying twice does not add a second include
    r = box("remove")
    assert r["ok"] is True, r
    assert box.conf.read_text() == SITE and not (box.dir / "nginx/snippets/cloudily-cdn-site_key_123.conf").exists()


def test_a_failing_nginx_test_undoes_the_change(box):
    (box.dir / "FAIL").write_text("")
    r = box()
    assert r["ok"] is False and "nginx -t failed" in r["detail"] and "emerg" in r["detail"], r
    assert box.conf.read_text() == SITE and not (box.dir / "nginx/snippets/cloudily-cdn-site_key_123.conf").exists()
    assert not (box.dir / "reloads").exists()


def test_unknown_domain_and_hostile_requests_change_nothing(box):
    assert box(domain="nope.example.net")["ok"] is False
    for raw in ("action=rm\nkey=site_key_123\ndomain=www.example.com\n",
                "action=apply\nkey=../../etc/passwd\ndomain=www.example.com\n",
                "action=apply\nkey=site_key_123\ndomain=www.example.com;touch pwned\n",
                "action=apply\nkey=ab\ndomain=www.example.com\n",
                "action=apply\nkey=site_key_123\ndomain=localhost\n"):
        r = box(raw=raw)
        assert r["ok"] is False, raw
    assert box.conf.read_text() == SITE and not (box.dir / "nginx/snippets").exists() and not list(box.dir.glob("pwned"))


def test_a_symlink_in_sites_enabled_stays_a_symlink(box):
    avail, enabled = box.dir / "nginx/sites-available", box.dir / "nginx/sites-enabled"
    avail.mkdir(); enabled.mkdir()
    (avail / "x").write_text(SITE)
    box.conf.unlink()
    try:
        (enabled / "x").symlink_to(avail / "x")
    except OSError:
        pytest.skip("cannot create symlinks here")
    assert box()["ok"] is True
    assert (enabled / "x").is_symlink() and "include snippets" in (avail / "x").read_text()


def test_nginx_without_sub_filter_is_refused_up_front_and_removal_still_works(box):
    (box.dir / "NOSUB").write_text("")
    r = box()
    assert r["ok"] is False and "sub_filter" in r["detail"], r
    assert box.conf.read_text() == SITE and not (box.dir / "nginx/snippets").exists()
    (box.dir / "NOSUB").unlink()
    assert box()["ok"] is True
    (box.dir / "NOSUB").write_text("")
    assert box("remove")["ok"] is True and box.conf.read_text() == SITE          # leftovers can always be removed
