# GitHub Actions build artifacts

The existing `Build linux/amd64`, `Build linux/arm64`, and `Build linux/arm`
QA jobs upload downloadable workflow artifacts. They do **not** create a GitHub
Release, tag, or release asset. `linux/arm` targets ARMv7 (`GOARM=7`).

After a workflow finishes:

1. Open **GitHub → Actions → QA → the workflow run**.
2. In the run summary, download the artifact for your architecture. Its name
   starts with `tun-linux-amd64-`, `tun-linux-arm64-`, or `tun-linux-arm-`.
3. Extract the downloaded ZIP. It contains one or more files named
   `tun-linux-<arch>-<full-commit-sha>.tar.gz` and a `SHA256SUMS` file. A
   multi-commit push produces an archive for each pushed commit in the same
   architecture artifact. The job log lists the exact commits built.
4. On Linux, verify and extract the archive you want:

   ```sh
   sha256sum -c SHA256SUMS
   tar -xzf tun-linux-amd64-<full-commit-sha>.tar.gz
   ./tun -h
   ```

Each inner archive contains the executable `tun` and `BUILD_INFO.txt` with the
commit and architecture. The tar archive preserves the executable permission.
Checksums detect accidental corruption; an attacker able to replace both the
artifact and checksum can forge them, so they are not a signature.

## Build and retention behavior

- On a push, the build jobs attempt every commit in the GitHub push payload,
  plus the checked-out tip if necessary. If a payload reaches GitHub's 2048
  commit limit, they attempt to reconstruct the complete range from the full
  checkout. A new-branch push can then include already-existing ancestor
  commits. If the range cannot be reconstructed, the job fails rather than
  silently claiming complete coverage. Deleted refs have no build target.
- GitHub creates one workflow run for a push, not one run for every commit in a
  multi-commit push. All those binaries are downloadable from that **one run**.
  The other QA jobs still check the run's checked-out revision, not every
  intermediate commit. A pull-request run builds its checked-out merge commit;
  its source-branch push run builds the pushed commits when that workflow runs.
- A failed revision does not prevent attempts for later revisions. The job fails
  and, when there is output to upload, includes `FAILED_BUILDS.txt` listing
  failures and `SHA256SUMS` for successful archives. Check the job log and
  overall QA status; an artifact alone is **not** proof that QA passed.
- These are workflow artifacts governed by the repository's Actions retention
  and storage settings. They expire; they are not permanent releases. A deleted
  workflow run also removes its artifacts. Reruns have a separate attempt suffix
  in the artifact name.
- GitHub may not emit events for exceptional bulk pushes, and the jobs have a
  60-minute timeout. Very large pushes may exceed runner time/storage limits;
  in such cases split the push into smaller batches or run builds separately.
  Historical commits from before this workflow was added are not backfilled.

The jobs cross-compile using Go 1.27.4 with CGO disabled. A successful ARM build
is compile evidence, not proof it has run on a real ARM device.
