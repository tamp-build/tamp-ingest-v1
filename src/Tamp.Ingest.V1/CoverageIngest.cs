using System.Text.Json.Serialization;

namespace Tamp.Ingest.V1;

/// <summary>
/// Body for <c>POST /ingest/coverage</c> (spec v1.2 §2.4). Normalized rollup —
/// adopter transforms OpenCover / cobertura / lcov into this shape.
/// </summary>
public sealed record CoverageIngestRequest
{
    // Hierarchy (flat)
    public required string Client { get; init; }
    public required string Project { get; init; }
    public required string Component { get; init; }
    public string? ComponentKind { get; init; }
    public string? Flavor { get; init; }
    public required string Version { get; init; }
    public string? CommitSha { get; init; }
    public string? Branch { get; init; }
    public string? BuildId { get; init; }
    public string? PullRequestRef { get; init; }

    /// <summary>Who produced this build — agent or human (spec v1.3). Optional; dropped on the wire when absent.</summary>
    public IngestActor? Actor { get; init; }

    /// <summary>Producing tool name (e.g. <c>"OpenCover"</c>, <c>"vitest@coverage-v8"</c>, <c>"cobertura"</c>).</summary>
    public required string ToolName { get; init; }
    public string? ToolVersion { get; init; }

    /// <summary>UTC instant the coverage report completed.</summary>
    public required DateTimeOffset CompletedAt { get; init; }

    /// <summary>Aggregate sequence (line) coverage percentage in [0, 100].</summary>
    public required decimal SequenceCoverage { get; init; }
    /// <summary>Aggregate branch coverage percentage in [0, 100]. Null when the format doesn't report branches.</summary>
    public decimal? BranchCoverage { get; init; }
    public required int CoveredSequences { get; init; }
    public required int TotalSequences { get; init; }

    /// <summary>Per-module breakdown (assembly / package).</summary>
    public required IReadOnlyList<CoverageModule> Modules { get; init; }

    /// <summary>
    /// Source text for the coverage source viewer. Optional on the wire, but the sink stores a
    /// <see cref="CoverageClass"/> only when its <see cref="CoverageClass.SourceFileRelativePath"/> matches the
    /// <see cref="CoverageSourceFile.RelativePath"/> of an entry here. Without this list only the overall and
    /// per-module numbers are stored.
    /// </summary>
    public IReadOnlyList<CoverageSourceFile>? SourceFiles { get; init; }
}

public sealed record CoverageModule
{
    public required string Name { get; init; }
    public required decimal SequenceCoverage { get; init; }
    public decimal? BranchCoverage { get; init; }
    public required int CoveredSequences { get; init; }
    public required int TotalSequences { get; init; }
    public required IReadOnlyList<CoverageClass> Classes { get; init; }
}

/// <summary>Coverage of one class (or one TS/JS file) within a <see cref="CoverageModule"/>.</summary>
/// <remarks>
/// The sink skips a class it cannot place, without an error: one with a blank <see cref="FullName"/>, one with a blank
/// <see cref="SourceFileRelativePath"/>, and one whose path is not also in <see cref="CoverageIngestRequest.SourceFiles"/>.
/// Compare <see cref="CoverageIngestResponse.ClassesCount"/> with the number sent to see whether any were skipped.
/// </remarks>
public sealed record CoverageClass
{
    /// <summary>Fully-qualified class name or source-file path (TS/JS).</summary>
    public required string FullName { get; init; }
    /// <summary>
    /// Path of the file that holds the class, relative to the repository root. It must equal (ignoring case) the
    /// <see cref="CoverageSourceFile.RelativePath"/> of an entry in <see cref="CoverageIngestRequest.SourceFiles"/>, or
    /// the sink does not store the class.
    /// </summary>
    public string? SourceFileRelativePath { get; init; }

    /// <summary>Old name of <see cref="SourceFileRelativePath"/>. Reads and sets that property; not a member of the JSON.</summary>
    [Obsolete("Use SourceFileRelativePath, the name the sink reads. SourceFile forwards to it.")]
    [JsonIgnore]
    public string? SourceFile
    {
        get => SourceFileRelativePath;
        init => SourceFileRelativePath = value;
    }

    public required decimal SequenceCoverage { get; init; }
    public required int CoveredSequences { get; init; }
    public required int TotalSequences { get; init; }
    /// <summary>1-based line numbers that were visited.</summary>
    public required IReadOnlyList<int> VisitedLines { get; init; }
    /// <summary>1-based line numbers that were NOT visited.</summary>
    public required IReadOnlyList<int> UnvisitedLines { get; init; }
}

public sealed record CoverageSourceFile
{
    public required string RelativePath { get; init; }
    public required string SourceText { get; init; }
}

/// <summary>
/// Response from <c>POST /ingest/coverage</c> (spec v1.2 §2.4). Tells you what the sink stored and which
/// build it landed on (TAM-293). Before this type existed, a producer could log only what it sent.
/// </summary>
public sealed record CoverageIngestResponse
{
    /// <summary>Sink-assigned ComponentVersion id, i.e. the build the report landed on.</summary>
    public required Guid ComponentVersionId { get; init; }
    /// <summary>Sink-assigned coverage report id.</summary>
    public required Guid CoverageReportId { get; init; }
    /// <summary>Modules stored.</summary>
    public int ModulesCount { get; init; }
    /// <summary>Classes stored.</summary>
    public int ClassesCount { get; init; }
    /// <summary>Source files stored.</summary>
    public int SourceFilesCount { get; init; }
    /// <summary>The build the sink resolved this ingest onto (TFND-266). <c>null</c> from sinks that predate the echo.</summary>
    public ResolvedBuild? Build { get; init; }
}
