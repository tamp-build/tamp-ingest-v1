namespace Tamp.Ingest.V1;

/// <summary>
/// Response from <c>POST /ingest/build-run</c> (spec v1.4 §2.9, TAM-301): what the sink recorded from a Tamp
/// event stream. Compare <see cref="LinesRead"/> and <see cref="Runs"/> with what you sent to tell "stored
/// what I sent" from "stored part of it".
/// </summary>
public sealed record BuildRunIngestResponse
{
    /// <summary>Sink-assigned ComponentVersion id, i.e. the build the runs landed on.</summary>
    public required Guid ComponentVersionId { get; init; }

    /// <summary>Non-blank lines the sink read from the body.</summary>
    public int LinesRead { get; init; }

    /// <summary>
    /// Lines read but not recorded: event types other than <c>build.*</c> and <c>target.*</c>. Ignoring them is
    /// normal; the stream carries far more than build status and timings.
    /// </summary>
    public int LinesIgnored { get; init; }

    /// <summary>One entry per <c>runId</c> in the body. A body may carry several runs (concatenated event files).</summary>
    public IReadOnlyList<BuildRunRecorded> Runs { get; init; } = Array.Empty<BuildRunRecorded>();

    /// <summary>The build the sink resolved this ingest onto.</summary>
    public ResolvedBuild? Build { get; init; }
}

/// <summary>One Tamp invocation (<c>runId</c>) the sink recorded.</summary>
public sealed record BuildRunRecorded
{
    /// <summary>The run's <c>runId</c> from the event stream. Re-posting the same id replaces that run.</summary>
    public required string RunId { get; init; }

    /// <summary>The run's <c>buildId</c> from the event stream.</summary>
    public string? BuildId { get; init; }

    /// <summary>
    /// <c>succeeded</c>, <c>failed</c>, <c>cancelled</c>, or <c>incomplete</c> when the stream had no
    /// <c>build.finished</c> (the sink never assumes success).
    /// </summary>
    public required string Status { get; init; }

    /// <summary>Targets recorded for the run.</summary>
    public int Targets { get; init; }

    /// <summary>Wall-clock duration from <c>build.finished</c>; <c>null</c> when the run is incomplete.</summary>
    public double? DurationMs { get; init; }

    /// <summary>True when this <c>runId</c> was already stored on the build and this upload replaced it.</summary>
    public bool Replaced { get; init; }

    /// <summary>The CI run link stored with this run (TFND-297), or <c>null</c> when none was sent.</summary>
    public string? CiRunUrl { get; init; }
}
