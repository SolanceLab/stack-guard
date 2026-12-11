# stack-guard — Copyright (c) 2026 House of Solance. PolyForm Noncommercial 1.0.0. Required Notice: Copyright (c) 2026 House of Solance (https://github.com/SolanceLab)
"""Worktree copies fold under their repository, and the scheduled check reads the pushed default branch. git runs for real
on temporary repositories; the network is faked and everything that would leave the computer is inspected."""
import json
import os
import shutil
import subprocess
import time
import unittest
from unittest import mock

from test_stack_guard import Base, FakeNet, fake_run, symlink
import stack_guard as sg

MAL = "MAL-2026-0001"
REAL_WHICH = shutil.which
REAL_RUN = sg.run_cmd
IDENT = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "protocol.file.allow=always"]


def git(folder, *args):
    return subprocess.run(["git"] + IDENT + ["-C", folder] + list(args), check=True, capture_output=True, text=True).stdout.strip()


def write(folder, name, text):
    path = os.path.join(folder, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def lock(*packages, pad=0):
    """A package-lock.json holding (name, version[, resolved]) packages."""
    entries = {}
    for p in packages:
        name, version = p[0], p[1]
        base = name.rsplit("/", 1)[-1]
        resolved = p[2] if len(p) > 2 else "https://registry.npmjs.org/%s/-/%s-%s.tgz" % (name, base, version)
        entries["node_modules/" + name] = {"version": version, "resolved": resolved}
    return json.dumps({"lockfileVersion": 3, "packages": entries, "padding": "x" * pad})


class Net(FakeNet):
    def __init__(self):
        super().__init__({"lodash": ["GHSA-aaaa-bbbb-cccc"], "evil-pkg": [MAL]})
        self.sent = []

    def __call__(self, url, body=None, timeout=30):
        self.sent.append(url + json.dumps(body or {}))
        if url == sg.OSV_VULN + MAL:
            return {"id": MAL, "summary": "malicious code"}
        return super().__call__(url, body, timeout)


class Repos(Base):
    def setUp(self):
        super().setUp()
        real = REAL_WHICH("git")
        if not real:
            self.skipTest("git is not installed")
        shutil.rmtree(self.folder)
        os.makedirs(self.folder)
        self.net = Net()
        for target, new in (("http_json", self.net),
                            ("run_cmd", lambda a, **k: REAL_RUN(a, **k) if os.path.basename(str(a[0])) == "git" else fake_run(a, **k)),
                            ("which", lambda n: real if n == "git" else "/usr/local/bin/" + n)):
            p = mock.patch.object(sg, target, new)
            p.start()
            self.addCleanup(p.stop)

    def repo(self, name, files, base=None):
        """A repository on branch main with these files committed."""
        d = os.path.join(base or self.folder, name)
        os.makedirs(d, exist_ok=True)
        git(d, "init", "-q", "-b", "main")
        self.commit(d, files)
        return d

    def commit(self, d, files):
        for name, text in files.items():
            write(d, name, text)
        git(d, "add", "-A", "-f")
        git(d, "commit", "-q", "--allow-empty", "-m", "c")

    def pushed(self, d):
        """Record the current commit as what origin's default branch held at the last fetch."""
        if "origin" not in git(d, "remote").split():
            git(d, "remote", "add", "origin", "https://example.invalid/x.git")
        git(d, "update-ref", "refs/remotes/origin/main", "HEAD")
        git(d, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")

    def stale(self, name, pushed_files, local_files):
        """A repository whose pushed main holds pushed_files and whose checkout (branch `old`) holds local_files."""
        d = self.repo(name, pushed_files)
        self.pushed(d)
        git(d, "checkout", "-q", "-b", "old")
        self.commit(d, local_files)
        return d

    def check(self, *flags):
        code, out = self.run_main("check", *flags, self.folder)
        self.assertEqual(code, 0, out)
        with open(os.path.join(self.folder, ".stack-guard", "reports", self.date[0] + ".json"), encoding="utf-8") as fh:
            return json.load(fh), out

    def due(self):
        shutil.rmtree(os.path.join(self.home, ".config", "stack-guard", "state"), True)  # forget the last scheduled start
        return self.check("--due", "00:00")

    def seen(self, findings):
        return sorted((f["project"], f["package"], f["version"]) for f in findings)

    def sent(self):
        return "\n".join(self.net.sent)


class BunLocks(Repos):
    def test_bun_only_project_on_disk_is_listed_not_parsed(self):
        write(self.folder, "bunapp/bun.lock", "{}")
        inv = sg.build_inventory(self.folder)
        self.assertEqual([(p["path"], p["lockfiles"]) for p in inv["projects"]], [("bunapp", ["bun.lock"])])
        self.assertIn("bun.lock: listed, packages not parsed", inv["projects"][0]["not_parsed"])
        self.assertIn("bun.lock", sg.render_inventory(inv))
        self.check()
        self.assertIn("bun.lock: listed, packages not parsed", self.report())

    def test_binary_bun_lockb_in_the_pushed_branch_is_listed_and_nothing_private_leaves(self):
        d = self.repo("bunapp", {})
        with open(os.path.join(d, "bun.lockb"), "wb") as fh:
            fh.write(b"#!/usr/bin/env bun\n\x00\xff\xfe@acme-private/secretlib\x00")
        self.commit(d, {})
        self.pushed(d)
        os.remove(os.path.join(d, "bun.lockb"))  # only the pushed copy has it, so it is read with git cat-file
        rep, _ = self.check("--pushed")
        self.assertIn("bun.lockb: listed, packages not parsed", self.report())
        self.assertEqual(rep["findings"], [])
        self.assertNotIn("secretlib", self.sent())


class Worktrees(Repos):
    def test_sibling_worktree_folder_is_not_a_second_project(self):
        d = self.repo("app", {"package-lock.json": lock(("lodash", "4.17.20"))})
        git(d, "worktree", "add", "-q", "-b", "feature", os.path.join(self.folder, "app.worktrees", "feature"))
        rep, out = self.check()
        self.assertEqual(self.seen(rep["findings"]), [("app", "lodash", "4.17.20")])
        self.assertEqual(list(rep["counts"]), ["app"])
        self.assertEqual(rep["local_findings"], [])
        self.assertIn("`app`: 1 worktree copy not counted.", self.report())
        self.assertIn("1 worktree copy not counted", sg.render_inventory(sg.build_inventory(self.folder)))
        self.assertIn("1 worktree copy not counted", out)
        inv = sg.build_inventory(self.folder)
        self.assertEqual(len(inv["projects"]), 2)  # nothing is removed
        self.assertEqual(sg.inventory_counts(inv)[0], 1)

    def test_problems_only_a_worktree_has_still_show_and_malicious_ones_count_once(self):
        d = self.repo("app", {"package-lock.json": lock(("left-pad", "1.3.0"))})
        for n in ("one", "two"):
            w = os.path.join(self.folder, "wt-" + n)
            git(d, "worktree", "add", "-q", "-b", n, w)
            write(w, "package-lock.json", lock(("lodash", "4.17.20"), ("evil-pkg", "1.0.0")))
        rep, _ = self.check()
        self.assertEqual(self.seen(rep["findings"]), [("app", "evil-pkg", "1.0.0")])
        self.assertEqual(self.seen(rep["local_findings"]), [("app", "lodash", "4.17.20")])
        md = self.report()
        self.assertIn("## Only in a local copy", md)
        self.assertIn("Only in the worktree copy `wt-one`", md)
        self.assertIn("2 worktree copies not counted", md)

    def test_worktree_with_its_main_folder_outside_the_scanned_area_is_counted(self):
        d = self.repo("main", {"package-lock.json": lock(("lodash", "4.17.20"))}, base=self.tmp)
        git(d, "worktree", "add", "-q", "-b", "f", os.path.join(self.folder, "wt"))
        rep, _ = self.check()
        self.assertEqual(self.seen(rep["findings"]), [("wt", "lodash", "4.17.20")])
        self.assertEqual(rep["worktrees"], [])

    def test_submodule_plain_copy_and_bare_repository_worktrees_stay_counted(self):
        lib = self.repo("lib", {"package-lock.json": lock(("lodash", "4.17.20"))}, base=self.tmp)
        top = self.repo("app", {"package-lock.json": lock(("lodash", "4.17.20"))})
        git(top, "submodule", "add", "-q", lib, "vendor")
        git(top, "commit", "-q", "-m", "sub")
        shutil.copytree(top, os.path.join(self.folder, "copy"), ignore=shutil.ignore_patterns(".git", "vendor"))
        bare = os.path.join(self.folder, "bare.git")
        subprocess.run(["git", "clone", "-q", "--bare", lib, bare], check=True, capture_output=True)
        git(bare, "worktree", "add", "-q", "-b", "x", os.path.join(self.folder, "bx"))
        git(bare, "worktree", "add", "-q", "-b", "y", os.path.join(self.folder, "by"))
        rep, _ = self.check()
        self.assertEqual(sorted(rep["counts"]), ["app", "app/vendor", "bx", "by", "copy"])

    def test_private_settings_and_names_from_a_worktree_stay_home(self):
        d = self.repo("api", {"requirements.txt": "requests==2.0.0\nsecretlib==1.0.0\n"})
        w = os.path.join(self.folder, "api-wt")
        git(d, "worktree", "add", "-q", "-b", "f", w)
        write(w, ".env", "PIP_INDEX_URL=https://pkgs.internal.example/simple\n")
        n = self.repo("web", {"package-lock.json": lock(("hush-ui", "1.0.0"))})
        nw = os.path.join(self.folder, "web-wt")
        git(n, "worktree", "add", "-q", "-b", "f", nw)
        write(nw, "package-lock.json", lock(("hush-ui", "1.0.0", "https://npm.internal.example/hush-ui.tgz")))
        self.check()
        for name in ("requests", "secretlib", "hush-ui"):
            self.assertNotIn(name, self.sent())
        inv = sg.build_inventory(self.folder)
        self.assertNotIn("hush-ui", "\n".join(sg.ordered_components(inv)))

    def test_committed_secret_is_named_once_across_worktrees(self):
        d = self.repo("app", {"package-lock.json": lock(), ".env": "API_TOKEN=abc123realvalue\n"})
        git(d, "worktree", "add", "-q", "-b", "f", os.path.join(self.folder, "app-wt"))
        w = os.path.join(self.folder, "app-wt2")
        git(d, "worktree", "add", "-q", "-b", "g", w)
        self.commit(w, {"only/package-lock.json": lock(), "only/.env": "OTHER_TOKEN=abc123realvalue\n"})
        rep, _ = self.check()
        self.assertEqual(sorted(f["file"] for f in rep["committed_secrets"]), ["app-wt2/only/.env", "app/.env"])

    def test_folding_is_not_reported_as_fixed_or_new(self):
        d = self.repo("app", {"package-lock.json": lock(("lodash", "4.17.20"))})
        w = os.path.join(self.folder, "zz")
        shutil.copytree(d, w, ignore=shutil.ignore_patterns(".git"))
        self.check()
        shutil.rmtree(w)
        git(d, "worktree", "add", "-q", "-b", "f", w)
        self.date[0] = "2026-10-24"
        rep, out = self.check()
        self.assertNotIn("Fixed since last time", out)
        self.assertIn("projects were read a different way than last time, so their changes are not compared today.", out)

    def test_a_report_from_before_this_change_is_compared_as_folders(self):
        self.repo("app", {"package-lock.json": lock(("lodash", "4.17.20"))})
        cur, _ = self.check()
        old = {k: v for k, v in cur.items() if k != "targets"}
        d = sg.diff_reports(dict(old, findings=[]), cur)
        self.assertEqual(len(d["new"]), 1)
        self.assertEqual(d["notes"], [])


class PushedBranch(Repos):
    def test_scheduled_run_reads_the_pushed_branch_and_manual_run_reads_the_folder(self):
        self.stale("app", {"package-lock.json": lock(("left-pad", "1.3.0"))}, {"package-lock.json": lock(("lodash", "4.17.20"))})
        manual, _ = self.check()
        self.assertEqual(self.seen(manual["findings"]), [("app", "lodash", "4.17.20")])
        self.assertEqual(manual["versions"], [])
        notified, _ = self.check("--notify")  # notifications alone change nothing about what is read
        self.assertEqual(self.seen(notified["findings"]), [("app", "lodash", "4.17.20")])
        for rep, out in (self.due(), self.check("--pushed")):
            self.assertEqual(rep["findings"], [])
            self.assertEqual(self.seen(rep["local_findings"]), [("app", "lodash", "4.17.20")])
            self.assertIn("read origin/main at ", rep["versions"][0])
            self.assertIn("last fetch unknown", rep["versions"][0])
            self.assertIn("checked out on `old`, 0 behind and 1 ahead of origin/main", rep["versions"][0])
            self.assertIn("lockfiles or manifests are not the pushed ones", rep["versions"][0])
            self.assertIn("The folder differs", out)
        self.assertIn("Only in the checkout `app`", self.report())
        self.assertIn("No known problems in the counted versions", self.report())

    def test_reverse_case_the_pushed_branch_has_the_problem(self):
        self.stale("app", {"package-lock.json": lock(("lodash", "4.17.20"))}, {"package-lock.json": lock(("left-pad", "1.3.0"))})
        rep, _ = self.due()
        self.assertEqual(self.seen(rep["findings"]), [("app", "lodash", "4.17.20")])
        self.assertTrue(rep["findings"][0]["source"].startswith("origin/main@"))
        self.assertEqual(rep["local_findings"], [])

    def test_uncommitted_lockfile_change_counts_as_a_difference(self):
        d = self.repo("app", {"package-lock.json": lock(("left-pad", "1.3.0"))})
        self.pushed(d)
        self.assertNotIn("differs", self.due()[0]["versions"][0])
        write(d, "package-lock.json", lock(("lodash", "4.17.20")))
        rep, _ = self.due()
        self.assertIn("The folder differs", rep["versions"][0])
        self.assertEqual(self.seen(rep["local_findings"]), [("app", "lodash", "4.17.20")])

    def test_malicious_package_only_in_the_checkout_is_counted_and_announced(self):
        self.stale("app", {"package-lock.json": lock()}, {"package-lock.json": lock(("evil-pkg", "1.0.0"))})
        self.due()
        self.date[0] = "2026-10-24"
        os.makedirs(os.path.join(self.home, "x"), exist_ok=True)
        with mock.patch.object(sg, "send_webhook", mock.Mock(return_value=None)) as hook:
            shutil.rmtree(os.path.join(self.folder, ".stack-guard", "reports"))
            self.check()
            self.date[0] = "2026-10-25"
            shutil.rmtree(os.path.join(self.home, ".config"), True)
            rep, out = self.check("--due", "00:00", "--notify")
        self.assertEqual(self.seen(rep["findings"]), [("app", "evil-pkg", "1.0.0")])
        self.assertIn("evil-pkg 1.0.0: MALICIOUS", hook.call_args[0][1])  # new key, so announced although what is read changed
        self.assertIn("Known malicious releases: 1", out)

    def test_switching_what_is_read_is_not_fixed_or_new(self):
        self.stale("app", {"package-lock.json": lock()}, {"package-lock.json": lock(("lodash", "4.17.20"))})
        self.check()
        self.date[0] = "2026-10-24"
        rep, out = self.due()
        self.assertNotIn("Fixed since last time", out)
        self.assertIn("projects were read a different way than last time, so their changes are not compared today.", out)
        self.date[0] = "2026-10-25"
        rep, out = self.check()
        self.assertNotIn("New problems", out)

    def test_project_only_on_the_pushed_branch_and_untracked_project(self):
        d = self.repo("app", {"api/package-lock.json": lock(("lodash", "4.17.20")), "readme": "x"})
        self.pushed(d)
        git(d, "checkout", "-q", "-b", "old")
        git(d, "rm", "-q", "-r", "api")
        git(d, "commit", "-q", "-m", "gone")
        write(d, "scratch/package-lock.json", lock(("lodash", "4.17.19")))
        rep, _ = self.due()
        self.assertEqual(self.seen(rep["findings"]), [("app/api", "lodash", "4.17.20"), ("app/scratch", "lodash", "4.17.19")])
        self.assertEqual(rep["local_findings"], [])

    def test_ignored_env_with_a_private_index_covers_the_pushed_branch(self):
        d = self.repo("api", {".gitignore": ".env\n", "svc/requirements.txt": "secretlib==1.0.0\n"})
        self.pushed(d)
        write(d, ".env", "PIP_INDEX_URL=https://pkgs.internal.example/simple\n")
        shutil.rmtree(os.path.join(d, "svc"))  # the folder is gone locally; only the pushed branch has it
        self.due()
        self.assertNotIn("secretlib", self.sent())

    def test_private_index_only_on_the_pushed_branch_covers_the_checkout(self):
        self.stale("api", {"uv.toml": 'index-url = "https://pkgs.internal.example/simple"\n', "requirements.txt": "secretlib==1.0.0\n"},
                   {"uv.toml": "", "requirements.txt": "secretlib==2.0.0\n"})
        self.due()
        self.assertNotIn("secretlib", self.sent())

    def test_unreadable_setting_in_the_pushed_branch_keeps_names_home(self):
        d = self.repo("api", {"requirements.txt": "secretlib==1.0.0\n", "real": "x"})
        symlink("real", os.path.join(d, "uv.toml"))
        self.commit(d, {})
        self.pushed(d)
        os.remove(os.path.join(d, "uv.toml"))
        rep, _ = self.due()
        self.assertNotIn("secretlib", self.sent())
        self.assertTrue(any("uv.toml` in origin/main is a symbolic link" in n for n in rep["not_checked"]))

    def test_no_remote_and_no_origin_head_check_the_folder_and_say_so(self):
        self.repo("lonely", {"package-lock.json": lock(("lodash", "4.17.20"))})
        d = self.repo("headless", {"package-lock.json": lock(("evil-pkg", "1.0.0"))})
        git(d, "remote", "add", "origin", "https://example.invalid/x.git")
        rep, _ = self.due()
        self.assertEqual(self.seen(rep["findings"]), [("headless", "evil-pkg", "1.0.0"), ("lonely", "lodash", "4.17.20")])
        notes = "\n".join(rep["not_checked"])
        self.assertIn("`lonely`: the pushed branch could not be read because it has no remote named origin", notes)
        self.assertIn("`headless`: the pushed branch could not be read because origin/HEAD is not set", notes)
        self.assertIn("not fully checked", notes)

    def test_partial_clone_checks_the_folder(self):
        d = self.stale("app", {"package-lock.json": lock()}, {"package-lock.json": lock(("lodash", "4.17.20"))})
        git(d, "config", "extensions.partialClone", "origin")
        rep, _ = self.due()
        self.assertEqual(self.seen(rep["findings"]), [("app", "lodash", "4.17.20")])
        self.assertIn("partial clone", "\n".join(rep["not_checked"]))

    def test_large_lockfile_is_read_and_one_over_the_cap_is_listed(self):
        d = self.repo("app", {"package-lock.json": lock(("lodash", "4.17.20"), pad=sg.MAX_SECRET_FILE + 10)})
        self.pushed(d)
        rep, _ = self.due()
        self.assertEqual(self.seen(rep["findings"]), [("app", "lodash", "4.17.20")])
        self.date[0] = "2026-10-24"
        with mock.patch.object(sg, "MAX_INPUT_BLOB", 100):
            rep, out = self.due()
        self.assertIn("`app/package-lock.json` in origin/main is too large to read", "\n".join(rep["not_checked"]))
        self.assertNotIn("Fixed since last time", out)  # losing coverage is not a fix
        self.date[0] = "2026-10-25"
        self.assertNotIn("New problems", self.due()[1])  # nor is regaining it news

    def test_unsafe_tree_path_is_not_read(self):
        d = self.repo("app", {"a`b/package-lock.json": lock(("lodash", "4.17.20"))})
        self.pushed(d)
        shutil.rmtree(os.path.join(d, "a`b"))
        rep, _ = self.due()
        self.assertEqual(rep["findings"], [])
        self.assertIn("unsafe path", "\n".join(rep["not_checked"]))

    def test_scanned_folder_inside_a_larger_repository(self):
        shutil.rmtree(self.folder)
        top = os.path.join(self.tmp, "big")
        self.folder = os.path.join(top, "inner")
        self.repo("big", {"inner/package-lock.json": lock(("lodash", "4.17.20")), "other/package-lock.json": lock(("evil-pkg", "1.0.0"))},
                  base=self.tmp)
        self.pushed(top)
        rep, _ = self.due()
        self.assertEqual(self.seen(rep["findings"]), [(".", "lodash", "4.17.20")])

    def test_last_fetch_date_and_stale_warning(self):
        d = self.repo("app", {"package-lock.json": lock()})
        self.pushed(d)
        head = os.path.join(d, ".git", "FETCH_HEAD")
        write(d, ".git/FETCH_HEAD", "")
        old = time.mktime((2026, 10, 1, 12, 0, 0, 0, 0, -1))
        os.utime(head, (old, old))
        line = self.due()[0]["versions"][0]
        self.assertIn("last fetch 2026-10-01", line)
        self.assertIn("22 days ago", line)

    def test_worktrees_of_an_outside_repository_stay_counted(self):
        d = self.repo("main", {"package-lock.json": lock(("lodash", "4.17.20"))}, base=self.tmp)
        self.pushed(d)
        for n in ("a", "b"):
            git(d, "worktree", "add", "-q", "-b", n, os.path.join(self.folder, n))
        rep, _ = self.due()
        self.assertEqual(self.seen(rep["findings"]), [("a", "lodash", "4.17.20"), ("b", "lodash", "4.17.20")])
        self.assertEqual(rep["worktrees"], [])

    def test_files_head_index_and_refs_are_unchanged(self):
        d = self.stale("app", {"package-lock.json": lock()}, {"package-lock.json": lock(("lodash", "4.17.20"))})
        git(d, "worktree", "add", "-q", "-b", "f", os.path.join(self.folder, "app-wt"))
        write(d, "package-lock.json", lock(("lodash", "4.17.19")))

        def snapshot():
            out = {}
            for base, dirs, files in os.walk(self.folder):
                dirs[:] = [x for x in dirs if x != ".stack-guard"]
                for f in files:
                    p = os.path.join(base, f)
                    with open(p, "rb") as fh:
                        out[p] = (fh.read(), os.stat(p).st_mtime_ns)
            return out

        before = snapshot()
        self.due()
        self.assertEqual(snapshot(), before)


class ReviewFixes(Repos):
    INDEX = "PIP_INDEX_URL=https://pkgs.internal.example/simple\n"
    PYPROJECT = '[project]\nname = "x"\ndependencies = ["secretlib @ https://pkgs.internal.example/s.tar.gz"]\n'

    def pins(self, *names):
        return "".join("%s%s1.0.0\n" % (n, "=" * 2) for n in names)

    def mcp(self, name):
        write(self.folder, ".mcp.json", json.dumps({"mcpServers": {"m": {"command": "uvx", "args": [name + "=" * 2 + "1.0.0"]}}}))

    def test_prune_state_drops_old_json_and_cache_keeps_md_and_recent(self):
        reports = sg.state_dir(self.folder, "reports")
        cache = sg.state_dir(self.folder, "cache")
        now = 1_800_000_000.0
        old = now - 40 * 86400
        fresh = now - 2 * 86400
        for name, mtime in (("2026-01-01.json", old), ("2026-01-01.md", old),
                            ("2026-12-09.json", fresh), ("2026-12-10.json", now)):
            p = os.path.join(reports, name)
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("{}")
            os.utime(p, (mtime, mtime))
        old_c = os.path.join(cache, "old.json")
        new_c = os.path.join(cache, "new.json")
        for p, mtime in ((old_c, now - 10 * 86400), (new_c, fresh)):
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("{}")
            os.utime(p, (mtime, mtime))
        with mock.patch.object(sg, "now_ts", lambda: now):
            sg.prune_state(self.folder)
        self.assertFalse(os.path.exists(os.path.join(reports, "2026-01-01.json")))
        self.assertTrue(os.path.exists(os.path.join(reports, "2026-01-01.md")))
        self.assertTrue(os.path.exists(os.path.join(reports, "2026-12-09.json")))
        self.assertTrue(os.path.exists(os.path.join(reports, "2026-12-10.json")))
        self.assertFalse(os.path.exists(old_c))
        self.assertTrue(os.path.exists(new_c))

    @unittest.skipIf(sg.tomllib is None, "dependency names in pyproject.toml need Python 3.11")
    def test_private_name_from_a_folder_that_is_no_project(self):
        self.repo("api", {"requirements.txt": self.pins("secretlib")})
        write(self.folder, "bare/pyproject.toml", self.PYPROJECT)
        self.mcp("secretlib")
        self.check()
        self.assertNotIn("secretlib", self.sent())

    @unittest.skipIf(sg.tomllib is None, "dependency names in pyproject.toml need Python 3.11")
    def test_private_name_only_on_the_pushed_branch_with_no_project_row(self):
        self.stale("lone", {"pyproject.toml": self.PYPROJECT}, {"pyproject.toml": ""})
        self.repo("api", {"requirements.txt": self.pins("secretlib")})
        self.mcp("secretlib")
        self.due()
        self.assertNotIn("secretlib", self.sent())

    def test_private_setting_in_one_outside_worktree_covers_its_sibling(self):
        d = self.repo("main", {"requirements.txt": self.pins("secretlib")}, base=self.tmp)
        self.pushed(d)
        for n in ("a", "b"):
            git(d, "worktree", "add", "-q", "-b", n, os.path.join(self.folder, n))
        write(os.path.join(self.folder, "b"), ".env", self.INDEX)
        for run in (self.check, self.due):
            run()
            self.assertNotIn("secretlib", self.sent())

    def test_malware_is_announced_without_a_comparison(self):
        self.stale("app", {"package-lock.json": lock()}, {"package-lock.json": lock(("evil-pkg", "1.0.0"))})
        with mock.patch.object(sg, "send_webhook", mock.Mock(return_value=None)) as hook, \
                mock.patch.object(sg, "notify_desktop") as desktop:
            rep, _ = self.check("--pushed", "--notify")
        for text in (hook.call_args[0][1], desktop.call_args[0][1]):
            self.assertIn("1 known malicious release(s)", text)
        self.assertIn("evil-pkg 1.0.0: MALICIOUS", hook.call_args[0][1])
        body = sg.notify_text(rep, dict(sg.diff_reports(dict(rep, osv_ok=False), rep)))[1]
        self.assertIn("evil-pkg 1.0.0: MALICIOUS", body)
        self.assertIn("Run /stack-guard", body)

    def test_source_follows_the_file_a_package_was_read_from(self):
        d = self.repo("app", {"package.json": "{}", "requirements.txt": self.pins("lodash")})
        self.pushed(d)
        write(d, "package-lock.json", lock(("lodash", "4.17.20")))
        rep, _ = self.due()
        sources = {f["ecosystem"]: f["source"] for f in rep["findings"]}
        self.assertEqual(sources["npm"], "folder")
        self.assertTrue(sources["PyPI"].startswith("origin/main@"))

    def test_withheld_service_venv_names_are_written_nowhere(self):
        inside, outside = os.path.join(self.folder, "app", ".venv"), os.path.join(self.tmp, "elsewhere")
        write(self.folder, "app/requirements.txt", self.pins("left-pad"))
        write(self.folder, "app/.env", self.INDEX)
        for venv, name in ((inside, "secretinside"), (outside, "secretoutside")):
            write(venv, "pyvenv.cfg", "home = %s\n" % self.tmp)
            write(venv, "bin/tool", "")
            write(venv, "lib/python3.12/site-packages/%s-7.7.7.dist-info/METADATA" % name, "Name: %s\nVersion: 7.7.7\n" % name)

        def services(root, inv):
            inv.update({"services": [], "ports": [], "service_targets": [], "service_notes": [], "service_unread": [], "service_untrusted": []})
            for label, venv in (("one", inside), ("two", outside)):
                sg.check_service({"label": label, "program": os.path.join(venv, "bin", "tool"), "script": None, "file": None,
                                  "status": "running", "where": "launchd"}, root, inv)

        prompts = []

        def agent(argv, **kw):
            if os.path.basename(str(argv[0])) == "git":
                return REAL_RUN(argv, **kw)
            if kw.get("input_text") is None:
                return fake_run(argv, **kw)
            prompts.append(repr((argv, kw["input_text"])))
            return 0, "Nothing to report."

        with mock.patch.object(sg, "scan_services", services), mock.patch.object(sg, "notify_desktop") as desktop, \
                mock.patch.object(sg, "send_webhook", mock.Mock(return_value=None)) as hook, mock.patch.object(sg, "run_cmd", agent):
            rep, out = self.check("--notify", "--agents")
        self.assertTrue(prompts)  # the agent step ran, so its prompts are among what is inspected
        written = [out, hook.call_args[0][1], desktop.call_args[0][1], self.sent()] + prompts
        for top, _, names in os.walk(os.path.join(self.folder, ".stack-guard")):
            for name in names:
                with open(os.path.join(top, name), encoding="utf-8", errors="replace") as fh:
                    written.append(fh.read())
        for text in written:
            for secret in ("secretinside", "secretoutside", "7.7.7"):
                self.assertNotIn(secret, text)

    def test_identical_worktrees_of_an_outside_repository_alert_once(self):
        d = self.repo("main", {"package-lock.json": lock()}, base=self.tmp)
        self.commit(d, {"package-lock.json": lock(("evil-pkg", "1.0.0"))})
        self.pushed(d)
        with mock.patch.object(sg, "send_webhook", mock.Mock(return_value=None)) as hook, mock.patch.object(sg, "notify_desktop"):
            for n in ("a", "b"):
                git(d, "worktree", "add", "-q", "-b", n, os.path.join(self.folder, n))
            rep, out = self.check("--pushed", "--notify")
            first = hook.call_args[0][1]
        self.assertEqual(self.seen(rep["findings"]), [("a", "evil-pkg", "1.0.0"), ("b", "evil-pkg", "1.0.0")])
        self.assertIn("1 known malicious release(s)", first)
        self.assertEqual(first.count("evil-pkg 1.0.0: MALICIOUS"), 1)
        self.assertIn("Known malicious releases: 1 ", out)
        head, body = sg.notify_text(rep, sg.diff_reports(dict(rep, findings=[]), rep))
        self.assertIn(": 1 new,", head)
        self.assertEqual(body.count("evil-pkg 1.0.0: MALICIOUS"), 1)


if __name__ == "__main__":
    unittest.main()
