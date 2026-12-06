# Start beta testing 1.0.0-beta.2

The current beta source is `1.0.0-beta.2`, Linux amd64 only. The published
image is still `ghcr.io/mitkox/opencyber:1.0.0-beta.1`; a beta.2 image has not
been published. The repository and the beta.1 image are public, so no
invitation is needed. arm64 is not supported.

```sh
docker pull ghcr.io/mitkox/opencyber:1.0.0-beta.1
docker image inspect ghcr.io/mitkox/opencyber:1.0.0-beta.1 \
  --format '{{.Id}} {{.Os}}/{{.Architecture}}'
```

The [v1.0.0-beta.1 release](https://github.com/mitkox/opencyber/releases/tag/v1.0.0-beta.1)
carries the image digest, SBOM, Trivy and Grype results and checksums. The image
has zero CRITICAL findings; 107 Trivy and 58 Grype HIGH findings remain and are
accepted for this beta. Hardware and production acceptance remain open. The
1,852 recorded unknown-license components are listed in the release assets and
`compliance/unknown-license-components.txt`; recording them does not waive
third-party terms.

The 1.0.0-beta.2 source refreshes Playwright to 1.65.1, Go to 1.27.4, the Rust
and Debian build bases, the pinned GitHub Actions and ruff-pre-commit, and
tracks Kali's Ghidra 12.2 Bouncy Castle release. It adds no MCP tools; the
catalog remains 253 tools. See [CHANGELOG.md](../CHANGELOG.md). A beta.2 image
is a candidate until the release gates in [RELEASE.md](RELEASE.md) are met and
the promoted digest is published.

Testers run their own local copies. Do not connect an untrusted tester to a
maintainer's Docker socket, backend, workspace, approval keys or host
credentials. Use synthetic evidence first, a separate workspace volume, no host
directory mounts or devices, and the network-disabled profile below.

## What you need

- A native Linux `amd64` Docker engine, and a user who can already run
  `docker info`. This beta is amd64-only; arm64 is not supported.
- Bash, Python 3 and a checkout of the public repository for the launcher
  script.
- An MCP client that can launch a local stdio server. OpenCyber supplies tools;
  the client supplies the agent and model.

This first exercise needs no hardware, target credentials, API keys or PoC
signing key. It writes and analyzes one synthetic log without contacting a
target. The launch command below uses the
[blue-team profile](BLUE_TEAM.md#start-an-isolated-case), with no container
network.

## 1. Start the published image

Clone the source for the launcher and documentation:

```sh
git clone https://github.com/mitkox/opencyber.git
cd opencyber
```

Use unused container and volume names. If either name exists, choose different
names in both the check and launch command:

```sh
if docker container inspect opencyber-beta >/dev/null 2>&1 || \
   docker volume inspect opencyber-beta >/dev/null 2>&1; then
  echo "opencyber-beta already exists; choose unused container and volume names" >&2
else
  bash scripts/opencyber-run.sh \
    --profile blue-team --offline \
    --image ghcr.io/mitkox/opencyber:1.0.0-beta.1 \
    --name opencyber-beta --volume opencyber-beta
fi
```

This creates container `opencyber-beta` and persistent workspace volume
`opencyber-beta`. The blue-team profile disables container networking,
capabilities and device passthrough. Other profiles retain the image's tools
but require the operator's authorization for real targets, network exposure
or hardware. See [Install](INSTALL.md) for the installer and source-build
paths.

Check readiness:

```sh
docker exec opencyber-beta opencyber-doctor --json
docker exec -e OPENCYBER_STRICT_CATALOG=1 opencyber-beta opencyber-mcp --self-test
```

Both commands should exit 0. Doctor should report `status: "ok"` with no
problems; the self-test's `catalog.matches` should be `true` in default full
mode. Optional integrations may be unavailable and are listed separately from
`missing_required_tools`, which should be empty. A healthy container does not
prove that a passed-through device works.

If a check fails, stop here and use [Troubleshooting](TROUBLESHOOTING.md).

### Optional: build the beta.2 candidate source

Building the beta.2 source locally is a development path, not a published
release. Use the same platform, Dockerfile and arguments as the release
procedure, then run the checks above against the local tag:

```sh
docker build --platform linux/amd64 --target runtime -t opencyber:1.0.0-beta.2 .
bash scripts/opencyber-run.sh \
  --profile blue-team --offline \
  --image opencyber:1.0.0-beta.2 \
  --name opencyber-beta2 --volume opencyber-beta2
```

The local image is unqualified. Do not describe it as the published beta or
share it as a release candidate without the matching SBOM, license and source
evidence.

## 2. Connect your MCP client

Configure the client to launch this command:

```sh
docker exec -i opencyber-beta opencyber-mcp
```

For clients using a `mcpServers` JSON configuration, the server entry is:

```json
{
  "mcpServers": {
    "opencyber": {
      "command": "docker",
      "args": ["exec", "-i", "opencyber-beta", "opencyber-mcp"]
    }
  }
}
```

Use the appropriate configuration location and format for your client from
[MCP integration](MCP_INTEGRATION.md). Restart or reconnect the client after
changing its configuration. Do not add `-t`: a terminal corrupts the stdio
protocol. Starting the command in a terminal opens a protocol stream, not an
interactive chat.

Ask the client to call `oc_catalog()` and `oc_doctor()`. In default full mode
the catalog advertises 253 tools. Tool availability depends on the image;
registered optional adapters can return `integration_unavailable` with a
remediation. Do not ask the agent to install missing integrations automatically.

## 3. Produce a first result

The `oc_*` examples below are MCP tool calls made by your client, not shell
commands. Have it perform these calls in order. Save the actual engagement ID
from the first response and use it in place of `eng_...` throughout.

```text
oc_engagement_create(
  name="Beta synthetic log",
  targets=["127.0.0.1"],
  objective="Check local evidence handling without target traffic"
)

oc_workspace_write(
  engagement_id="eng_...",
  path="artifacts/beta-events.jsonl",
  content="{\"timestamp\":\"2026-10-25T12:00:00Z\",\"message\":\"Synthetic beta event from 192.0.2.1\"}\n"
)

oc_file_triage(engagement_id="eng_...", path="artifacts/beta-events.jsonl")
oc_log_timeline(engagement_id="eng_...", path="artifacts/beta-events.jsonl", format="jsonl")
oc_audit_verify(engagement_id="eng_...")
```

The triage responses summarize saved reports. Read each returned `report_path`
with `oc_workspace_read` to inspect the individual indicators and event times.
Check the following results:

| Call | What to check |
| --- | --- |
| Create/write | `ok: true`, a new engagement ID, and the file under that engagement |
| File triage | A source SHA-256, `complete: true`, and a `report_path` under `evidence/triage/`; the IPv4 indicators include `192.0.2.1` |
| Timeline | One event at `2026-10-25T12:00:00Z`, complete analysis, and a saved report path |
| Audit verification | `valid: true` for the engagement's hash chain |

To test evidence transfer, select actual report paths returned above together
with the synthetic log:

```text
oc_evidence_export(
  engagement_id="eng_...",
  paths=["artifacts/beta-events.jsonl", "evidence/triage/ACTUAL_REPORT.json"]
)
```

Retain the returned `sha256` separately. Then call `oc_evidence_verify` using
the returned archive `path` and that independently retained value as
`expected_sha256`. Expect `valid: true`. The verifier reads the archive without
extracting it. A successful verification establishes internal consistency and
agreement with your retained hash; it does not establish who originally
produced the evidence.

For the next exercise, use the [blue-team guide](BLUE_TEAM.md) for supplied
PCAPs and logs or the [user guide](USER_GUIDE.md) for an authorized lab target.
Read [PoC chains](POC_CHAINS.md) before using approval-gated execution.

## 4. Send a useful report

Use the public [bug report form](https://github.com/mitkox/opencyber/issues/new/choose)
for ordinary defects. Email suspected vulnerabilities or conduct concerns
privately to [tech@mitkox.com](mailto:tech@mitkox.com); follow
[Security](../SECURITY.md) for the security report details. Keep exploit
details and secrets out of issues.

Include the image reference and local image identity, for example:

```sh
docker image inspect ghcr.io/mitkox/opencyber:1.0.0-beta.1 \
  --format '{{.Id}} {{.RepoDigests}}'
```

Remove target data, credentials and workspace contents before posting.
