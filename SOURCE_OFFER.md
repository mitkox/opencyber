# Corresponding source offer

OpenCyber Harness images contain independently licensed programs, including
software distributed under the GPL, AGPL, LGPL, CPL, Nmap Public Source License,
Volatility Software License and other licenses that require source availability
or preservation of specific terms.

The image is intended for research, defensive analysis and authorized testing.
That purpose does not grant redistribution rights or change any component's
license. The Apache-2.0 license on OpenCyber source and this source offer do not
override custom terms, commercialization restrictions or database/API licenses.

For each OpenCyber Harness container image distributed by this project, the
maintainers will provide the complete corresponding source code that they are
required to provide under those licenses. This offer is valid for at least three
years from the date the applicable image version was last distributed.
Any longer period required by an applicable component license remains in effect.

During the beta, request the corresponding source bundle from
[tech@mitkox.com](mailto:tech@mitkox.com), or open an issue in the public
[repository](https://github.com/mitkox/opencyber/issues), with:

- the title `Corresponding source request`;
- the image reference and immutable identity (the published beta image ID or
  digest, or a qualified registry image's digest);
- the requested component or source package;
- whether electronic delivery is sufficient.

Electronic delivery is provided without charge. If physical media is requested
and legally required, the maintainers may charge no more than the reasonable
cost of performing that distribution.

Where an applicable license extends this offer to any third party, repository
access or a beta invitation is not required to request that source. Beta access
controls do not restrict recipients' rights under the licenses of the
components they receive.

## Published beta source

The complete first-party source for the public beta is the public Git
repository at the tag being distributed. The
[v1.0.0-beta.1 release](https://github.com/mitkox/opencyber/releases/tag/v1.0.0-beta.1)
carries the image metadata, SBOM, scan results, checksums and recorded license
evidence:

```sh
git clone https://github.com/mitkox/opencyber.git
git -C opencyber checkout v1.0.0-beta.1
gh release download v1.0.0-beta.1 \
  --repo mitkox/opencyber --dir opencyber-beta
```

The release assets are connected-download evidence, not an image archive. The
image is public at `ghcr.io/mitkox/opencyber:1.0.0-beta.1`. Third-party
corresponding source is supplied on request through the process above; a source
checkout alone does not cover every bundled component.

The public beta image is unqualified; repository access does not waive
third-party obligations. Its source is supplied under each component's original
terms, with no added vendor agreement or repository-access condition on
separately licensed source rights. The earlier
[v0.5.0-private-beta.1](https://github.com/mitkox/opencyber/releases/tag/v0.5.0-private-beta.1)
archive remains frozen and is not the current delivery.

## Source capture and qualified releases

- Harness source and build scripts are available in this public repository. Its
  Apache-2.0 license remains in effect.
- A qualified beta candidate must be accompanied by its captured
  corresponding-source payloads, checksummed manifests, SBOMs and license bundle. Obtain them from the
  maintainer with the candidate receipt; a source checkout alone does not cover
  every bundled component. Unresolved source or license obligations block
  qualification and public promotion. Their presence in the published beta does
  not resolve them or confer a redistribution grant.
- Nmap, Ncat, Ndiff, Nping and the bundled Nmap scripts require the exact
  applicable license and source coverage. Include the Kali source package,
  patches and build inputs for the binary version actually distributed.
  The required offline assets retain their own
  notices and source coverage. WPScan retains its unmodified custom license and
  copyright notices; this offer does not confer commercial or database rights.
- For future public releases, those payloads and manifests will be publicly
  downloadable [release assets](https://github.com/mitkox/opencyber/releases)
  for each published version.
- Build the Docker `corresponding-source` target with the same platform and
  arguments as the runtime to capture exact Kali source archives, Debian
  patches and build scripts, source-built dependencies, Python sdists, Ruby gem
  sources, and direct build trees before ephemeral inputs are discarded.
- `scripts/generate-corresponding-source.sh IMAGE OUTPUT_DIRECTORY PLATFORM
  CAPTURED_SOURCE_DIRECTORY` verifies source coverage and binary identity
  against the tested candidate and exports the actual source archive. Package
  names, versions, license texts, and upstream URLs alone are not corresponding
  source delivery.
- `scripts/generate-license-bundle.sh` separately exports installed notices and
  source-package identifiers; that notice bundle supplements the source
  archives rather than replacing them.
- Go/Rust dependency sources, exact direct source inputs, and the Dockerfile
  controlling compilation and installation are included in the captured
  payloads. Explicit permissive-license source exemptions are recorded in the
  manifest; an unresolved obligation fails the release gate.

For airgapped delivery, transfer the verified source payloads, notices,
checksums, SBOMs and candidate receipt alongside the image archive on the
approved media. Source reconstruction may require a connected build environment;
the runtime image and local assets must be qualified separately with networking
disabled. A source offer, configured build or local probe is not a completed
image qualification.

For future workflow-generated candidate/public archives split into `.part-*`
assets, concatenate all parts in lexical order before checking their recorded
complete-archive checksum and then the extracted `SOURCE-SHA256SUMS`. For the
published private preview, use the helper and checksum names above. The source
receipt identifies the runtime local image ID, platform, and manifest hash; release evidence maps
that identity to the immutable published registry digest.

Qualified candidates and public releases require the source manifest, SPDX
SBOM, CycloneDX SBOM, license bundle, checksums and image provenance under
[docs/RELEASE.md](docs/RELEASE.md). The private preview's manifest is not a
signed provenance attestation. No public 0.5.0 release is currently claimed.
Source requests should identify the image and component; do not attach
engagement data or credentials.
