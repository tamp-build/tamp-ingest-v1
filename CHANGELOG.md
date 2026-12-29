# Changelog

All notable changes to `Tamp.Ingest.V1` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.10.1] - 2026-12-28 - clients that share an `HttpClient` each send to their own sink

### Fixed

- **A client on a shared `HttpClient` could send its evidence and its token to another client's host.** The cause was in `Tamp.Http` (tamp-build/tamp-http#19); this version moves from `Tamp.Http` 0.3.0 to 0.3.1. The first client set the `BaseAddress` of the `HttpClient`, and every later client sent there.
  - **Who was affected:** you, if you passed one `HttpClient` to two `TampIngestClient`s for different sinks, to a `TampIngestClient` and a client from another package built on `Tamp.Http`, or passed one that already had another `BaseAddress`. A client without the `httpClient` argument was not affected, and neither were clients for the same sink.
  - **What to do:** replace the ingest token (`cli_…` or `prj_…`) of each client that was not the first one, unless you trust the host that received it. If that host was a sink that accepted the token, the evidence is stored there and not where you meant it to go.
  - **After upgrading:** no code change is needed. The requests of a client that does not share its `HttpClient` are the same as those of 0.10.0, apart from the version in `User-Agent`. If you set default headers of your own on an `HttpClient` you pass in, the same values are sent, but the order can differ: your `User-Agent` and `Accept` now always come before the client's, and your other headers after them.

### Changed

- **An `HttpClient` you pass in is no longer modified.** Code that read `BaseAddress` or the default headers from it after constructing a client must read `BaseUri`, or look at the request (#44).

## [0.10.0] - 2026-12-28 - per-class coverage reaches the sink

### Fixed

- **`PostCoverageAsync` delivered no per-class coverage** (#28). The path of a class went out as `sourceFile`, but the sink reads `sourceFileRelativePath`. It skips a class without a path and does not report it, so the call returned 200 with `classesCount: 0`. The overall and per-module numbers were stored; the class rows and the line-level source overlay were not.
  - **Who was affected:** every caller of `PostCoverageAsync` that sent classes. Raw Cobertura or OpenCover files posted to `/ingest/coverage/raw` do not go through this type and were not affected.
  - **After upgrading:** existing code works after a rebuild or a package update, because `SourceFile` now sets the new property. Post the report again for a build whose class rows you need; the sink replaces the stored report. Check `ClassesCount` in the response.
  - **Source files are needed too:** the sink stores a class only when its path is also the `RelativePath` of an entry in `SourceFiles`. The XML docs now say so.

### Added

- **`CoverageClass.SourceFileRelativePath`**, sent as `sourceFileRelativePath`.

### Deprecated

- **`CoverageClass.SourceFile`** forwards to `SourceFileRelativePath` and gives compiler warning CS0618. It is no longer a JSON member: a saved request that has `sourceFile` in it must be renamed to `sourceFileRelativePath` before it is read back into `CoverageIngestRequest`.

## [0.9.1] - 2026-12-25 - built against Tamp 1.21.2 and Tamp.Http 0.3.0

### Changed

- Built against Tamp.Core, Tamp.Sarif and Tamp.Sbom 1.21.2 (were 1.21.1) and Tamp.Http 0.3.0 (was 0.2.0). No change to the API of this package.


## [0.9.0] - 2026-12-09 - CI run links on build runs

### Added

- **`PostBuildRunAsync(hierarchy, eventsNdjson, ciRunUrl, ct)`** (TFND-297): links the CI run that produced the event stream, so it shows on the run. tamp-findings stores it on every run in the body and links it as **CI** on the Build history page.
  - **Omitted when blank:** a `null` or blank `ciRunUrl` sends no parameter. The sink answers 400 to an explicit empty value, and re-posting a run without a URL clears the stored one.
  - **Checked before sending:** a URL that isn't absolute `https` with a host, is over 512 characters, or contains whitespace or control characters throws `ArgumentException` before the upload. That's the same check the sink makes.
  - **Additive:** the 0.8.0 overload without `ciRunUrl` is unchanged, so 0.8.0 callers keep working without a rebuild.
- **`BuildRunRecorded.CiRunUrl`:** the CI link the sink stored with each run in the ingest response.
- **`BuildEvidence.BuildRuns`** (`BuildRunEvidence`): what `ReadBuildEvidenceAsync` reports about build runs. It gives the run count and the latest run's id, status, timing, targets, failed targets and `LatestCiRunUrl`. Before this, the client didn't read the section at all.


## [0.8.0] - 2026-12-09 - build-run ingest (PostBuildRunAsync)

### Added

- **`POST /ingest/build-run`: `PostBuildRunAsync`** ([#18](https://github.com/tamp-build/tamp-ingest-v1/pull/18), TAM-301), with `BuildRunIngestResponse` / `BuildRunRecorded`. It posts a build's status and per-target timings to the sink as Tamp's own event stream (`--events <path>` / `TAMP_EVENTS`), unmodified. This is the role tamp-beacon held before it was retired ([tamp ADR 0028](https://github.com/tamp-build/tamp/blob/main/docs/adr/0028-retire-tamp-beacon.md)).
  - **Query string:** unlike the other routes, the body is the raw stream, so the hierarchy tuple goes in the query string. Client, project and version are required. Commit, branch, build id, pull-request ref and flavor are sent when set.
  - **Content type:** always `application/x-ndjson`.
  - **Several runs per body:** files from several runs may be concatenated into one body, and re-posting a `runId` replaces that run.
  - **Response:** counts the lines read and ignored and lists each run recorded.

### Internal

- GitHub Actions pinned to commit SHAs ([#16](https://github.com/tamp-build/tamp-ingest-v1/pull/16)); repository wired into SonarQube Cloud ([#15](https://github.com/tamp-build/tamp-ingest-v1/pull/15)); test stack, SourceLink and the Tamp core pin brought to current ([#17](https://github.com/tamp-build/tamp-ingest-v1/pull/17)).

## [0.7.0] - 2026-11-20 - .NET 11 in, .NET 8 and .NET 9 out

### Changed

- **Multi-targets `net10.0;net11.0`** instead of `net8.0;net9.0;net10.0` ([ADR 0015](https://github.com/tamp-build/tamp/blob/main/docs/adr/0015-target-framework-strategy.md)). .NET 11 shipped 2026-11-10 and .NET 8 and .NET 9 reached end of support the same day; the rule is to add a TFM the day a release ships and drop one the day Microsoft ends its support. `global.json` pins SDK 11.0.100.

  **If you target `net8.0` or `net9.0`, stay on the previous version** — this one carries no assets your project can resolve.

- **`Tamp.*` pinned to 1.21.0**, which carries a SARIF fix worth knowing about if this project's output is read as evidence: before 1.21.0, a SARIF result whose scanner omitted `level` was read as `none` — the least severe value — instead of the declared `warning`, on every runtime before net11 ([tamp#166](https://github.com/tamp-build/tamp/issues/166)).

- **Publishing moved to nuget.org trusted publishing (OIDC).** The `tamp_nuget_api_key` org secret expired 2026-11-01 along with every other pre-2026-08-17 nuget.org key. The publish job now mints a short-lived key from its own OIDC token, so there is no long-lived credential to rotate or leak.

## [0.6.0] — 2026-10-31

Additive only: no signature changes. Closes [#12](https://github.com/tamp-build/tamp-ingest-v1/issues/12). Shapes come
from tamp.findings' live `/openapi/v1.json` (server build `0.1.0-alpha+6cd91fc`).

### Added

- **`ResolvedBuild? Build`** on `FindingsIngestResponse`, `SbomIngestResponse`, `CoverageIngestResponse`,
  `TestResultsIngestResponse` and `ScanRunsIngestResponse` (TFND-266). It is the build the sink **resolved** the ingest onto:
  `componentVersionId`, `versionString`, `commitSha`, `flavor`, `branch`, `pullRequestRef`, `createdAt`. It is `null` from
  sinks that predate the echo.
- **`ReadBuildEvidenceAsync(commitSha, project?, client?, flavor?, pullRequestRef?)`**, wrapping `GET /ingest/builds/{commitSha}`
  (TFND-265). It returns `BuildEvidenceResponse`: per build, coverage, test results, SBOM, findings per scanner, scan runs, quality
  gate, container image, analysis coverage, scan usage, and the conformance/diagnostics counts. A `null` section or an empty list
  means not stored. It returns `null` on 404, because the sink answers 404 for both unknown and out-of-scope commits and never
  confirms existence. `scanner` and `status` are read as strings, so scanners this client doesn't know yet still deserialize.
- `FindingsIngestResponse.CvesAttached` / `CvesUnattached`.

## [0.5.0] — 2026-10-31

TAM-293, from strata-home's nightly post-mortem.

### Changed (source-compatible; recompile required)

- **Every ingest method now returns the sink's typed response** instead of a bare `Task`. A producer can now log what
  was stored and which build it landed on, not just what it sent. Shapes are taken field for field from tamp.findings'
  `*IngestResponse` records:
  - `PostCoverageAsync` → `CoverageIngestResponse` (`componentVersionId`, `coverageReportId`, `modulesCount`, `classesCount`, `sourceFilesCount`)
  - `PostTestResultsAsync` → `TestResultsIngestResponse` (`componentVersionId`, `testRunReportId`, `suitesCount`, `casesCount`)
  - `PostScanRunsAsync` → `ScanRunsIngestResponse` (`componentVersionId`, `receiptsUpserted`)
  - `PostPostureAsync` → `PostureIngestResponse` (`projectId`, `accepted`, `created`, `updated`)
  - `PostSbomProvenanceAsync` → `SbomProvenanceResponse` (`snapshotId`, `provenanceType`, `uploadedAt`)

  `await client.PostCoverageAsync(...)` call sites compile unchanged. The method signatures changed, so already-compiled
  callers must rebuild against 0.5.0. A 2xx response with an empty body, or one missing the required id, now throws
  instead of passing silently.
- **`TampIngestClient` defaults `RequestTimeout` to 5 minutes** (`DefaultIngestTimeout`), suited to long replace-on-ingest
  calls. It is enforced by Tamp.Http 0.2.0 (TAM-294), whose failures state the elapsed time, the endpoint and the
  innermost cause. An injected `HttpClient`'s own `Timeout` still applies, and the error names it when it fires.
- User-Agent now reports the real package version (it was hard-coded `Tamp.Ingest.V1/0.2.0`).

### Added

- `ScannerKind.Nuclei` (sink `Nuclei = 23`) and `ScannerKind.SonarQube` (sink `SonarQube = 24`). They go on the wire by
  name, so a Nuclei DAST producer no longer has to push `Unknown` + subCategory `"dast"`.

### Dependencies

- Tamp.Http 0.1.1 → 0.2.0, and Tamp.Core 1.17.2 → 1.17.3 (Tamp.Http 0.2.0 requires `Tamp.Core >= 1.17.3`).

## [0.4.0] — 2026-10-29

### Added

- **`POST /ingest/posture`** (TAM-290): `PostPostureAsync` plus `PostureIngestRequest` / `PostureObservation` / `PostureStatus`.
  Repo/org security-posture facts with no build hierarchy. The status is serialized to the sink's lowercase-hyphenated tokens
  (`not-applicable`) via a property-level converter.

## [0.3.0] — 2026-10-12

### Added

- **`SbomComponent.DevDependency`** (`bool?`, camelCase `devDependency`) — marks a dev/build-only component (test SDKs, analyzer closures like `Microsoft.NETCore.Platforms`, `System.*` shims) vs something that ships. Drives tamp-findings' SBOM-staleness **VEX exemption** (TFND-226). Nullable + omitted when unset, so adopters who don't classify are unaffected.
- **`CycloneDxSbomMapper.FromCycloneDx` / `BuildRequest`** take an optional `Func<SbomComponent,bool>? isDevDependency` classifier. When supplied, every mapped component gets an explicit `DevDependency` (true/false). The mapper sees only the package graph, so dev-vs-shipping is **producer input** — compute it from the build (per-project `project.assets.json`: shipping = packable libs; dev = test projects + `DevelopmentDependency`/`PrivateAssets=all`/analyzer closures) and pass the predicate.

Closes [#8](https://github.com/tamp-build/tamp-ingest-v1/issues/8). This retires the hand-rolled `/ingest/sbom` POST in tamp-core's findings-ingest nightly (which ported the classifier + wire shape as a stopgap); it can go back to `PostSbomAsync`.

## [0.2.2] — 2026-09-27

### Added

- Package now ships XML documentation files (`.xml`) alongside the assembly, so consumers get IntelliSense and API docs. (Mirrors [tamp-build/tamp#3](https://github.com/tamp-build/tamp/pull/50).)

### Fixed

- **`CycloneDxSbomMapper.BuildRequest` now emits `components[].vulnerabilities: []`** on every mapped component (rather than dropping the field as null). The deployed tamp.findings sink as of 2026-05-26 returns 500 (empty body) when `vulnerabilities` is missing, even though spec §2.1 marks it optional. Defaulting here keeps the wire payload sink-compatible without forcing every adopter to remember the quirk. Per-component vulnerabilities are typically pushed via `/sbom-vulnerabilities/upsert` anyway. Surfaced during the tamp framework's first live ingest run against `tamp-findings.brewingcoder.com`.

## [0.2.0] — 2026-05-26

### Changed — BREAKING

Full rewrite of every endpoint to match the v1.2 spec republish and the 11 golden fixtures committed to `tamp-build/tamp-findings` at `tests/Fixtures/Ingest/v1/`. Pre-0.2.0 wire shape was based on spec v1.0/v1.1 which v1.2 retracted; the deployed sink never accepted those shapes. **0.1.x callers won't deserialize successfully against any live tamp.findings instance** — every endpoint changed paths, query-vs-body, or body shape. See migration notes below.

- **Hierarchy is now flat-inline in every `/ingest/*` body.** No `?clientName=` / `?versionString=` / `?scanner=` query params anywhere. New `IngestHierarchy` record carries the tuple; per-endpoint request records spread it at the root.
- **`/ingest/sbom` accepts the normalized `SbomIngestRequest`**, not raw CycloneDX. Adopters wrap their `CycloneDxBom` via the new `CycloneDxSbomMapper.BuildRequest(hierarchy, bom, …)`. Returns `SbomIngestResponse` with `componentVersionId` + `sbomSnapshotId` + counts.
- **`/ingest/findings` accepts a flat `findings[]` array via `FindingsIngestRequest`** with `scanner` in the body. Adopters reshape SARIF via the new `SarifFindingsMapper.BuildRequest(hierarchy, scanner, log, defaultSubCategory)`. Returns `FindingsIngestResponse` with insert/update/reopen/close/suppress counts. SARIF→findings severity mapping is `error→High / warning→Medium / note→Low / none→Info`.
- **`/sbom-vulnerabilities/upsert` keys off `snapshotId`** (returned by `/ingest/sbom`), not the hierarchy tuple. Note the path: **no `/ingest/` prefix**. New `SbomVulnerabilitiesUpsertRequest`/`Response` records. Adopters pair the SBOM POST with this in the same build step so the snapshot id is in hand.
- **`/ingest/scan-runs` body is flat** — `receipts[]` at the root, no `componentVersion: {…}` wrapper. New `ScanRunStatus` enum (`Succeeded / Failed / Skipped`) replaces the prior exit-code field. New `ScanRunReceipt` fields: `scanner`, `status`, `startedAt`, `completedAt`, `findingsCount`, `toolName`, `toolVersion`, `notes`.
- **`/ingest/coverage` is a rich normalized DTO** — `modules[].classes[]` tree with per-class `visitedLines[]` / `unvisitedLines[]`, optional `sourceFiles[]` for the coverage viewer. Replaces the thin 0.1.x `CoverageIngestRequestDto`.
- **`/ingest/test-results` is a rich normalized DTO** — `suites[].cases[]` tree with per-case `outcome` (Passed / Failed / Skipped / Inconclusive), `errorMessage`, `errorStackTrace`. Replaces the thin 0.1.x `TestResultsIngestRequestDto`.
- **`/ingest/sbom-snapshots/{id}/provenance`** — path corrected from 0.1.x's `/ingest/sbom/{id}/provenance` (404 against the live sink).
- **Wire enums are PascalCase** (matches sink's default `JsonStringEnumConverter`). `ScannerKindExtensions.ToWire()` (lowercase / hyphenated, from 0.1.x) is preserved for the legacy URL-form callers but isn't used by the new body-style endpoints.
- **`DateTimeOffset` UTC instants emit as `2026-05-26T01:30:00Z`**, not `+00:00` — matches the v1.2 golden fixtures.
- **Removed:** `IngestBuildContext` record (now `IngestHierarchy`), `CoverageIngestRequestDto`, `TestResultsIngestRequestDto`, the 0.1.x `ScanRunReceipt`, `SbomVulnerability`, `SbomSnapshotResponse`. All replaced with v1.2-aligned types under per-endpoint files.

### Added

- 75 unit + integration tests across net8 / net9 / net10:
  - 11 fixture round-trip tests asserting the typed DTOs deserialize the golden fixtures and re-serialize structurally-equal JSON (null-tolerant on the original side, since fixtures explicitly spell out `"buildId": null` for documentation).
  - `CycloneDxSbomMapperTests` covers empty BOM, license flattening (expression / id / name), hash flattening, dependency-edge resolution across `bom-ref → purl`, drop-on-unresolvable.
  - `SarifFindingsMapperTests` covers level→severity mapping, title trimming (≤ 512 + first-line-only), null-rule-id / null-message fallbacks, default-sub-category broadcast, multi-run flatten ordering.
  - `TampIngestClientTests` covers every endpoint's path + method + auth + body shape + enum casing + decimal/UTC serialization + error mapping.
- `IngestJsonOptions.Default` — canonical serializer settings (camelCase, drop-nulls, PascalCase string enums, UTC-Z timestamps). Shared by the client and both mappers.

### Migration from 0.1.x

```csharp
// 0.1.x
var ctx = new IngestBuildContext { Client = "c", Project = "p", Component = "comp", Version = "v" };
await client.PostSbomAsync(ctx, cycloneDxBom);
await client.PostFindingsAsync(ctx, ScannerKind.Roslyn, sarifLog);

// 0.2.0
var hierarchy = new IngestHierarchy { Client = "c", Project = "p", Component = "comp", Version = "v" };
var sbomResponse = await client.PostSbomAsync(hierarchy, cycloneDxBom);                   // returns SbomIngestResponse
await client.PostFindingsAsync(hierarchy, ScannerKind.Roslyn, sarifLog);                  // returns FindingsIngestResponse

// New /sbom-vulnerabilities/upsert flow (keys off the SbomSnapshotId)
await client.PostSbomVulnerabilitiesUpsertAsync(new SbomVulnerabilitiesUpsertRequest
{
    SnapshotId = sbomResponse.SbomSnapshotId,
    Vulnerabilities = vulns,
});
```

### Why

Second-adopter integration (the tamp framework's own build) surfaced that the 0.1.x wire shape — built against the published spec v1.0/v1.1 — didn't match the deployed sink at `tamp-findings.brewingcoder.com`. Each request returned 400 (empty body, since fixed sink-side via ProblemDetails). tamp.findings then published v1.2 + 11 golden fixtures drawn from production traffic. 0.2.0 is the catch-up release that brings the typed client into alignment with the actual sink. Going forward, tamp.findings generates the spec straight from `Tamp.Findings.Api/Contracts/*.cs` (TFND-46), eliminating this drift class.

## [0.1.1] — 2026-05-26

### Added

- `ScannerKind` expanded from 11 → 23 values to match the full spec §3.1 vocabulary (v1.1): added `Checkov`, `Tfsec`, `Kics`, `Zap`, `Spectral`, `Oasdiff`, `Cosign`, `NetArchTest`, `DependencyCruiser`, `Stryker`, `Coverlet`, `OsvScanner`. Wire values match the spec exactly (`netarchtest`, `dependency-cruiser`, `osv-scanner`, etc.). Purely additive; existing 0.1.0 callers are unaffected.
- Tripwire test asserting the enum's wire-value set equals the spec's canonical list — drift now fails CI rather than silently mis-routing findings to `Unknown` sink-side.

### Why

Second-adopter integration (tamp framework itself) surfaced that the enum I shipped at 0.1.0 covered fewer than half the spec's scanner vocabulary. Until 0.1.1, calls using e.g. `Tamp.OsvScanner.V2`-emitted SARIF had to be tagged `ScannerKind.Unknown` and lose attribution sink-side. 0.1.1 closes that gap without disturbing any 0.1.0 call shape.

## [0.1.0] — 2026-05-26

### Added

- Initial release. Typed C# client + DTOs for the `tamp-ingest-v1` egress contract:
  - `TampIngestClient` derives from `Tamp.Http.TampApiClient` (auth + base HTTP plumbing) and exposes one async method per ingest endpoint: `PostSbomAsync`, `PostSbomProvenanceAsync`, `PostFindingsAsync`, `PostCoverageAsync`, `PostTestResultsAsync`, `PostScanRunsAsync`, `PostSbomVulnerabilitiesAsync`.
  - `IngestBuildContext` record carries the hierarchy tuple (`Client` → `Project` → `Component` → `Version`) plus optional axes (`Flavor`, `CommitSha`, `Branch`, `PullRequestRef`, `BuildId`). Renders as the canonical query string every endpoint expects.
  - `ScannerKind` enum mirrors the spec's canonical scanner vocabulary (Unknown / OpenGrep / TruffleHog / CodeQL / Trivy / Grype / Syft / Roslyn / ReSharper / ESLint / AxeCore). New values are non-breaking — sinks route unknowns through their `Unknown` path.
  - `Severity` enum (Info / Low / Medium / High / Critical) for scan-run + vulnerability rollups.
  - DTOs: `CoverageIngestRequestDto`, `TestResultsIngestRequestDto`, `ScanRunReceipt`, `SbomVulnerability`, `SbomSnapshotResponse`.
  - SARIF + SBOM bodies serialize via `SarifWriter.Serialize` / `SbomWriter.Serialize` so the canonical case-sensitive wire shape is preserved. Other DTOs use the base client's camelCase + drop-nulls serializer.
  - Collection endpoints (`/ingest/scan-runs`, `/ingest/sbom-vulnerabilities`) are no-op on empty input — caller doesn't need to guard.
  - Auth always bearer, wrapped in `Tamp.Secret` (`TAMP004`-friendly; never leaked to logs / process listings).
- 48 unit tests across net8 / net9 / net10 covering query-string canonical ordering + escaping, scanner / severity enum wire mappings, per-endpoint method + path + body + auth, error mapping (`ApiClientException` 4xx / `ApiServerException` 5xx with captured body), empty-collection no-op behavior, and cancellation propagation.

### Why

The Tamp framework intentionally does not bundle its ingest contract — sinks beyond tamp.findings (DefectDojo bridge, enterprise pipeline ingestors, third-party dashboards) should be reachable from any .NET build path, not just `Tamp.Build`-driven ones. `Tamp.Ingest.V1` is the typed adapter for any caller that wants to speak the contract without re-deriving wire shapes from the spec.

### Closes

- TAM-274 / TAM-275 (sink-side rollup of Tamp.Security.Pipeline metrics) — server-side consumers can now reach via this typed client.
