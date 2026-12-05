"""Build downloadable Linux artifacts for commits represented by a QA run."""
import argparse
import gzip
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tarfile
import tempfile

SHA = re.compile(r'^[0-9a-f]{40}$')


def select_commits(event_name, event, head_sha, repo=None):
    if event_name == 'push' and event.get('deleted') is True:
        return []
    if not isinstance(head_sha, str) or not SHA.fullmatch(head_sha) or head_sha == '0' * 40:
        raise ValueError('invalid checked-out commit SHA')
    commits = []
    if event_name == 'push':
        entries = event.get('commits')
        if not isinstance(entries, list):
            raise ValueError('push event has no commit array')
        if event.get('after', head_sha) != head_sha:
            raise ValueError('push after SHA does not match the checked-out SHA')
        reported = []
        for entry in entries:
            sha = entry.get('id') if isinstance(entry, dict) else None
            if not isinstance(sha, str) or not SHA.fullmatch(sha) or sha == '0' * 40:
                raise ValueError('push event contains an invalid commit SHA')
            reported.append(sha)
        if len(entries) >= 2048:
            # GitHub caps the payload array. Reconstruct the complete range
            # from the full checkout, or fail explicitly if that is impossible.
            before = event.get('before')
            if repo is None or not isinstance(before, str) or not SHA.fullmatch(before):
                raise ValueError('push commit list may be truncated; full history is required')
            cmd = ['git', 'rev-list', '--reverse', '--topo-order', head_sha]
            if before != '0' * 40:
                cmd.append('^' + before)
            try:
                full = subprocess.check_output(cmd, cwd=repo, text=True, stderr=subprocess.PIPE).splitlines()
            except subprocess.CalledProcessError as exc:
                raise ValueError('cannot reconstruct the full pushed commit range') from exc
            if any(not SHA.fullmatch(sha) for sha in full) or not set(reported).issubset(full):
                raise ValueError('reconstructed commit range does not cover the push payload')
            reported = full
        seen = set()
        for sha in reported:
            if sha not in seen:
                seen.add(sha)
                commits.append(sha)
    if head_sha not in commits:
        commits.append(head_sha)
    return commits


def build_commit(repo, temp_dir, output, sha, arch):
    """Use a detached temporary worktree; never change the checked-out revision."""
    with tempfile.TemporaryDirectory(prefix='tun-source-', dir=temp_dir) as temporary:
        temporary = pathlib.Path(temporary)
        source = temporary / 'source'
        stage = temporary / 'stage'
        stage.mkdir()
        subprocess.run(['git', 'worktree', 'add', '--detach', str(source), sha],
                       cwd=repo, check=True)
        try:
            env = dict(os.environ, CGO_ENABLED='0', GOOS='linux', GOARCH=arch)
            if arch == 'arm':
                env['GOARM'] = '7'
            binary = stage / 'tun'
            subprocess.run(['go', 'build', '-trimpath', '-buildvcs=true', '-o', str(binary), '.'],
                           cwd=source, env=env, check=True)
            if not binary.is_file() or binary.is_symlink():
                raise RuntimeError('Go build did not produce a regular binary')
            binary.chmod(0o755)
            info = stage / 'BUILD_INFO.txt'
            build_info = 'Commit: %s\nTarget: linux/%s\n' % (sha, arch)
            if arch == 'arm':
                build_info += 'GOARM: 7\n'
            info.write_text(build_info)
            archive = output / ('tun-linux-%s-%s.tar.gz' % (arch, sha))
            pending = output / (archive.name + '.partial')
            try:
                # Do not record the temporary filename in the gzip header.
                with pending.open('wb') as raw:
                    with gzip.GzipFile(filename='', mode='wb', fileobj=raw) as compressed:
                        with tarfile.open(fileobj=compressed, mode='w') as tar:
                            tar.add(binary, arcname='tun')
                            tar.add(info, arcname='BUILD_INFO.txt')
                os.replace(pending, archive)
            finally:
                pending.unlink(missing_ok=True)
            return archive
        finally:
            subprocess.run(['git', 'worktree', 'remove', '--force', str(source)],
                           cwd=repo, check=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--arch', choices=('amd64', 'arm64', 'arm'), required=True)
    args = parser.parse_args()
    temp_dir = pathlib.Path(os.environ['RUNNER_TEMP']).resolve()
    with open(os.environ['GITHUB_EVENT_PATH'], encoding='utf-8') as event_file:
        event = json.load(event_file)
    repo = pathlib.Path.cwd()
    commits = select_commits(os.environ['GITHUB_EVENT_NAME'], event, os.environ['GITHUB_SHA'], repo=repo)
    if not commits:
        raise ValueError('deleted refs have no build target')
    output = temp_dir / 'tun-artifacts' / args.arch
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError('artifact output directory must be empty')
    archives, failures = [], []
    for sha in commits:
        print('Building linux/%s commit %s' % (args.arch, sha), flush=True)
        try:
            archives.append(build_commit(repo, temp_dir, output, sha, args.arch))
        except (OSError, RuntimeError, subprocess.CalledProcessError, tarfile.TarError) as exc:
            # Never upload an unchecked archive if packaging or cleanup failed.
            (output / ('tun-linux-%s-%s.tar.gz' % (args.arch, sha))).unlink(missing_ok=True)
            print('Build failed for %s: %s' % (sha, exc), file=sys.stderr, flush=True)
            failures.append(sha)
    if archives:
        with open(output / 'SHA256SUMS', 'w', encoding='utf-8') as sums:
            for archive in archives:
                with archive.open('rb') as binary:
                    digest = hashlib.file_digest(binary, 'sha256').hexdigest()
                sums.write('%s  %s\n' % (digest, archive.name))
    if failures:
        (output / 'FAILED_BUILDS.txt').write_text('\n'.join(failures) + '\n')
        print('Failed builds: %s' % ', '.join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
