"""Tests for the commit selection used by the GitHub build-artifact jobs."""
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tarfile
import tempfile
import unittest

from qa.build_artifacts import select_commits

A = 'a' * 40
B = 'b' * 40
C = 'c' * 40


class CommitSelectionTests(unittest.TestCase):
    def test_push_builds_every_reported_commit_once_including_tip(self):
        event = {'deleted': False, 'commits': [{'id': A}, {'id': B}, {'id': A}]}
        self.assertEqual(select_commits('push', event, B), [A, B])

    def test_push_with_empty_commit_list_builds_tip(self):
        self.assertEqual(select_commits('push', {'deleted': False, 'commits': []}, C), [C])

    def test_tip_is_built_if_missing_from_payload(self):
        self.assertEqual(select_commits('push', {'deleted': False, 'commits': [{'id': A}]}, B), [A, B])

    def test_pull_request_builds_checked_out_merge_sha_only(self):
        event = {'commits': [{'id': A}, {'id': B}]}
        self.assertEqual(select_commits('pull_request', event, C), [C])

    def test_invalid_commit_id_fails_closed(self):
        with self.assertRaises(ValueError):
            select_commits('push', {'deleted': False, 'commits': [{'id': 'not-a-commit'}]}, B)

    def test_push_after_must_match_checked_out_sha(self):
        with self.assertRaises(ValueError):
            select_commits('push', {'deleted': False, 'after': A, 'commits': [{'id': A}]}, B)

    def test_missing_push_commit_array_fails_closed(self):
        with self.assertRaises(ValueError):
            select_commits('push', {'deleted': False}, B)

    def test_full_payload_limit_fails_instead_of_silently_omitting_commits(self):
        with self.assertRaises(ValueError):
            select_commits('push', {'deleted': False, 'commits': [{'id': A}] * 2048}, B)

    def test_deleted_ref_has_no_build_target(self):
        self.assertEqual(select_commits('push', {'deleted': True, 'commits': []}, '0' * 40), [])


class BuilderProcessTests(unittest.TestCase):
    def setUp(self):
        if shutil.which('git') is None:
            self.skipTest('git is required')
        self.tmp = tempfile.TemporaryDirectory(prefix='tun-artifact-test-')
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.repo = self.root / 'repo'
        self.repo.mkdir()
        self.git_env = dict(os.environ, GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
                            GIT_TERMINAL_PROMPT='0')
        self.git('init', '-q')
        self.git('config', 'user.email', 'qa@example.invalid')
        self.git('config', 'user.name', 'isolated QA')
        self.shas = []
        for i in range(2):
            (self.repo / 'input.txt').write_text('revision %d\n' % i)
            self.git('add', 'input.txt')
            self.git('commit', '-qm', 'fixture revision %d' % i)
            self.shas.append(self.git('rev-parse', 'HEAD').strip())
        self.fakebin = self.root / 'bin'
        self.fakebin.mkdir()
        fakego = self.fakebin / 'go'
        fakego.write_text('''#!/usr/bin/env python3
import os, pathlib, subprocess, sys
sha = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
if os.environ.get('GOARCH') == 'arm' and os.environ.get('GOARM') != '7':
    print('incorrect GOARM', file=sys.stderr)
    sys.exit(8)
if sha == os.environ.get('TEST_FAIL_SHA'):
    print('intentional build failure', file=sys.stderr)
    sys.exit(7)
out = pathlib.Path(sys.argv[sys.argv.index('-o') + 1])
out.write_text(sha)
out.chmod(0o755)
''')
        fakego.chmod(0o755)
        self.script = pathlib.Path(__file__).with_name('build_artifacts.py').resolve()

    def git(self, *args):
        return subprocess.check_output(['git', *args], cwd=self.repo, env=self.git_env,
                                       text=True, stderr=subprocess.STDOUT)

    def run_builder(self, fail_sha='', arch='amd64'):
        event = self.root / 'event.json'
        event.write_text(json.dumps({'deleted': False, 'commits': [{'id': sha} for sha in self.shas]}))
        env = dict(self.git_env, PATH=str(self.fakebin) + os.pathsep + os.environ['PATH'],
                   RUNNER_TEMP=str(self.root), GITHUB_EVENT_NAME='push',
                   GITHUB_EVENT_PATH=str(event), GITHUB_SHA=self.shas[-1], TEST_FAIL_SHA=fail_sha)
        return subprocess.run(['python3', str(self.script), '--arch', arch], cwd=self.repo,
                              env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)

    def test_builds_both_pushed_commits_and_checksums(self):
        result = self.run_builder()
        self.assertEqual(result.returncode, 0, result.stdout)
        output = self.root / 'tun-artifacts' / 'amd64'
        archives = sorted(output.glob('*.tar.gz'))
        self.assertEqual(len(archives), 2, result.stdout)
        sums = (output / 'SHA256SUMS').read_text()
        for sha in self.shas:
            archive = output / ('tun-linux-amd64-' + sha + '.tar.gz')
            self.assertTrue(archive.is_file(), str(archive))
            self.assertIn(hashlib.sha256(archive.read_bytes()).hexdigest() + '  ' + archive.name, sums)
            with tarfile.open(archive, 'r:gz') as tar:
                binary = tar.extractfile('tun')
                info = tar.extractfile('BUILD_INFO.txt')
                self.assertIsNotNone(binary)
                self.assertIsNotNone(info)
                assert binary is not None and info is not None
                self.assertEqual(binary.read().decode(), sha)
                self.assertTrue(tar.getmember('tun').mode & 0o111)
                self.assertIn(sha, info.read().decode())
        self.assertEqual(self.git('rev-parse', 'HEAD').strip(), self.shas[-1], 'source checkout changed')

    def test_gzip_header_does_not_expose_temporary_filename(self):
        result = self.run_builder()
        self.assertEqual(result.returncode, 0, result.stdout)
        output = self.root / 'tun-artifacts' / 'amd64'
        for sha in self.shas:
            archive = output / ('tun-linux-amd64-' + sha + '.tar.gz')
            header = archive.read_bytes()[:10]
            self.assertEqual(header[:3], b'\x1f\x8b\x08', 'not a gzip stream')
            self.assertEqual(header[3] & 0x08, 0,
                             'gzip header must not embed the temporary .partial filename')
            with tarfile.open(archive, 'r:gz') as tar:
                self.assertEqual(set(tar.getnames()), {'tun', 'BUILD_INFO.txt'})

    def test_large_push_uses_complete_git_history(self):
        event = {'deleted': False, 'before': self.shas[0],
                 'commits': [{'id': self.shas[1]}] * 2048}
        self.assertEqual(select_commits('push', event, self.shas[1], repo=self.repo), [self.shas[1]])

    def test_large_new_branch_push_uses_all_reachable_history(self):
        event = {'deleted': False, 'before': '0' * 40,
                 'commits': [{'id': self.shas[1]}] * 2048}
        self.assertEqual(select_commits('push', event, self.shas[1], repo=self.repo), self.shas)

    def test_arm_uses_explicit_armv7_target(self):
        result = self.run_builder(arch='arm')
        self.assertEqual(result.returncode, 0, result.stdout)
        archive = self.root / 'tun-artifacts' / 'arm' / ('tun-linux-arm-' + self.shas[0] + '.tar.gz')
        with tarfile.open(archive, 'r:gz') as tar:
            info = tar.extractfile('BUILD_INFO.txt')
            assert info is not None
            self.assertIn('GOARM: 7', info.read().decode())

    def test_failed_revision_does_not_hide_successful_revision(self):
        result = self.run_builder(fail_sha=self.shas[0])
        self.assertNotEqual(result.returncode, 0, result.stdout)
        output = self.root / 'tun-artifacts' / 'amd64'
        self.assertTrue((output / ('tun-linux-amd64-' + self.shas[1] + '.tar.gz')).is_file())
        self.assertFalse((output / ('tun-linux-amd64-' + self.shas[0] + '.tar.gz')).exists())
        self.assertIn(self.shas[0], (output / 'FAILED_BUILDS.txt').read_text())


if __name__ == '__main__':
    unittest.main()
