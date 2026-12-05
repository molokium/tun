# Secondary QA checks

These checks are excluded from the default QA run by project decision, not
because their underlying issues were fixed. Default runs print `SKIP` for each
selected test. Set `TUN_QA_SECONDARY=1` to execute them. Their failures should
be investigated when their features become relevant:

- `TestQAConfigRejectInvalidJSON`: malformed/trailing configuration input.
- `TestQAConfigRejectInvalidBuild`: invalid configuration startup diagnostics.
- `TestQARouterHostFilterHandlesFragmentation`: HTTP host routing with a
  fragmented header.
- `TestQARouterRoundRobinAcrossBackends`: `rfwtcp` round-robin selection.
- `test_untrusted_server_first_ssh_banner_reaches_client`: SSH client waiting
  for the server banner while TLS multiplexing is enabled.

Security-related invalid-build cases remain in the default suite as
`TestQAConfigSecurityRejectInvalidBuild`; the broader secondary test also
retains its original assertions. SNI map lookup is intentionally
case-sensitive; the primary suite checks that a case-mismatched name takes the
configured default path.

## Run locally

From the project root, using the Go toolchain specified in the workflow:

```sh
TUN_QA_SECONDARY=1 go test -race -count=1 -timeout=120s ./core/context ./core/router \
  -run '^(TestQAConfigRejectInvalidJSON|TestQAConfigRejectInvalidBuild|TestQARouterHostFilterHandlesFragmentation|TestQARouterRoundRobinAcrossBackends)$'

TUN_QA_SECONDARY=1 GOFLAGS='-mod=readonly -race' GORACE='halt_on_error=1:exitcode=66:atexit_sleep_ms=0' \
  python3 -m unittest -v qa.integration.test_fssh_deployment.FsshDeploymentTests.test_untrusted_server_first_ssh_banner_reaches_client
```

These tests are known to fail on the current code. Run them in an isolated
local/CI environment; the SSH fixture uses local processes and ephemeral ports.
IPv6 remains separately opt-in via `TUN_QA_IPV6=1`; neither opt-in changes
runtime behavior.

## Run on GitHub Actions

Choose **Actions → QA → Run workflow** and enable `run_secondary`. This adds
separate **Secondary Go checks (manual)** and **Secondary server-first SSH
check (manual)** jobs. Their failures are visible in that manually triggered
run. Normal push, pull-request and scheduled runs do not execute those jobs.
The workflow alone does not configure branch protection or prove GitHub Actions
has been run. Other main-scope failures, including the example server JSON and
module tidy check where applicable, are not changed by this classification.
