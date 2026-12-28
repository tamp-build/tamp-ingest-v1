using System.Collections;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;
using Xunit;

namespace Tamp.Ingest.V1.Tests;

/// <summary>
/// The exact JSON member names each request type puts on the wire. The sink ignores a member it does not know, so a
/// wrong name loses data behind a 200 (#28). The fixture round-trip tests cannot see that: a fixture with the same
/// wrong name still round-trips.
/// </summary>
/// <remarks>
/// Every property of the request is filled, so a property added later appears in the JSON and has to be added to the
/// list here. The names are also checked against <c>Fixtures/sink-request-members.txt</c>, what the sink reads.
/// </remarks>
public class WireNameTests
{
    private static readonly string[] Hierarchy =
    [
        "client", "project", "component", "componentKind", "flavor", "version", "commitSha", "branch", "buildId",
        "pullRequestRef", "actor", "actor.id", "actor.kind",
    ];

    [Fact]
    public void Sbom_request_sends_exactly_these_names() => AssertWire<SbomIngestRequest>("SbomIngestRequest",
    [
        .. Hierarchy, "serialNumber", "specVersion", "toolName", "toolVersion",
        "metadataTools[]", "metadataTools[].vendor", "metadataTools[].name", "metadataTools[].version",
        "components[]", "components[].purl", "components[].name", "components[].version", "components[].kind",
        "components[].license", "components[].hashes", "components[].hashes.key", "components[].devDependency",
        "components[].vulnerabilities[]", "components[].vulnerabilities[].advisoryId",
        "components[].vulnerabilities[].severity", "components[].vulnerabilities[].title",
        "components[].vulnerabilities[].description", "components[].vulnerabilities[].referenceUrl",
        "dependencies[]", "dependencies[].parentPurl", "dependencies[].childPurl",
    ]);

    [Fact]
    public void Findings_request_sends_exactly_these_names() => AssertWire<FindingsIngestRequest>("IngestRequest",
    [
        .. Hierarchy, "scanner", "findings[]", "findings[].ruleId", "findings[].severity", "findings[].title",
        "findings[].description", "findings[].filePath", "findings[].line", "findings[].snippet", "findings[].subCategory",
    ]);

    [Fact]
    public void Coverage_request_sends_exactly_these_names() => AssertWire<CoverageIngestRequest>("CoverageIngestRequest",
    [
        .. Hierarchy, "toolName", "toolVersion", "completedAt", "sequenceCoverage", "branchCoverage", "coveredSequences",
        "totalSequences",
        "modules[]", "modules[].name", "modules[].sequenceCoverage", "modules[].branchCoverage",
        "modules[].coveredSequences", "modules[].totalSequences",
        "modules[].classes[]", "modules[].classes[].fullName", "modules[].classes[].sourceFileRelativePath",
        "modules[].classes[].sequenceCoverage", "modules[].classes[].coveredSequences",
        "modules[].classes[].totalSequences", "modules[].classes[].visitedLines[]", "modules[].classes[].unvisitedLines[]",
        "sourceFiles[]", "sourceFiles[].relativePath", "sourceFiles[].sourceText",
    ],
    // In the published spec (v1.2 section 2.4) but not read by the sink, which stamps its own time of ingest. No data is lost.
    notReadBySink: ["completedAt"]);

    [Fact]
    public void Test_results_request_sends_exactly_these_names() => AssertWire<TestResultsIngestRequest>("TestResultsIngestRequest",
    [
        .. Hierarchy, "toolName", "toolVersion", "completedAt", "durationMs", "totalCount", "passedCount", "failedCount",
        "skippedCount", "inconclusiveCount",
        "suites[]", "suites[].assemblyName", "suites[].className", "suites[].totalCount", "suites[].passedCount",
        "suites[].failedCount", "suites[].skippedCount", "suites[].durationMs",
        "suites[].cases[]", "suites[].cases[].name", "suites[].cases[].outcome", "suites[].cases[].durationMs",
        "suites[].cases[].errorMessage", "suites[].cases[].errorStackTrace",
    ]);

    [Fact]
    public void Scan_runs_request_sends_exactly_these_names() => AssertWire<ScanRunsIngestRequest>("ScanRunIngestRequest",
    [
        .. Hierarchy, "receipts[]", "receipts[].scanner", "receipts[].status", "receipts[].startedAt",
        "receipts[].completedAt", "receipts[].findingsCount", "receipts[].toolName", "receipts[].toolVersion", "receipts[].notes",
    ]);

    [Fact]
    public void Sbom_vulnerabilities_request_sends_exactly_these_names() => AssertWire<SbomVulnerabilitiesUpsertRequest>("OsvVulnerabilityUpsertRequest",
    [
        "snapshotId", "vulnerabilities[]", "vulnerabilities[].packageName", "vulnerabilities[].packageVersion",
        "vulnerabilities[].advisoryId", "vulnerabilities[].severity", "vulnerabilities[].title",
        "vulnerabilities[].description", "vulnerabilities[].referenceUrl",
    ]);

    [Fact]
    public void Posture_request_sends_exactly_these_names() => AssertWire<PostureIngestRequest>("PostureIngestRequest",
    [
        "client", "project", "source", "observations[]", "observations[].checkId", "observations[].status",
        "observations[].detail", "observations[].observedAt",
    ]);

    [Fact]
    public async Task PostCoverage_sends_the_class_path_under_the_name_the_sink_reads()
    {
        var body = await PostCoverageWithClassAsync(new CoverageClass
        {
            FullName = "Foo", SourceFileRelativePath = "src/Foo.cs", SequenceCoverage = 50m,
            CoveredSequences = 1, TotalSequences = 2, VisitedLines = [1], UnvisitedLines = [2],
        });

        var sent = body.GetProperty("modules")[0].GetProperty("classes")[0];
        Assert.Equal("src/Foo.cs", sent.GetProperty("sourceFileRelativePath").GetString());
        Assert.False(sent.TryGetProperty("sourceFile", out _));
    }

    [Fact]
    public async Task The_obsolete_SourceFile_forwards_to_the_name_the_sink_reads()
    {
#pragma warning disable CS0618 // the forwarder is what is tested
        var c = new CoverageClass
        {
            FullName = "Foo", SourceFile = "src/Foo.cs", SequenceCoverage = 50m,
            CoveredSequences = 1, TotalSequences = 2, VisitedLines = [1], UnvisitedLines = [2],
        };
        Assert.Equal("src/Foo.cs", c.SourceFile);
#pragma warning restore CS0618
        Assert.Equal("src/Foo.cs", c.SourceFileRelativePath);

        var sent = (await PostCoverageWithClassAsync(c)).GetProperty("modules")[0].GetProperty("classes")[0];
        Assert.Equal("src/Foo.cs", sent.GetProperty("sourceFileRelativePath").GetString());
        Assert.False(sent.TryGetProperty("sourceFile", out _));
    }

    private static async Task<JsonElement> PostCoverageWithClassAsync(CoverageClass c)
    {
        var handler = new CapturingHandler();
        using var http = new HttpClient(handler);
        using var client = new TampIngestClient(new Uri("https://sink.example.com/"), new Secret("test-token", "cli_test"), http);
        await client.PostCoverageAsync(new CoverageIngestRequest
        {
            Client = "C", Project = "P", Component = "P", Version = "1", ToolName = "OpenCover",
            CompletedAt = DateTimeOffset.UnixEpoch, SequenceCoverage = 50m, CoveredSequences = 1, TotalSequences = 2,
            Modules = [new CoverageModule { Name = "M", SequenceCoverage = 50m, CoveredSequences = 1, TotalSequences = 2, Classes = [c] }],
            SourceFiles = [new CoverageSourceFile { RelativePath = "src/Foo.cs", SourceText = "class Foo;" }],
        });
        return JsonSerializer.Deserialize<JsonElement>(handler.Sent.Single().Body!);
    }

    private static void AssertWire<T>(string sinkType, string[] expected, string[]? notReadBySink = null)
    {
        var json = JsonSerializer.Serialize((T)Fill(typeof(T)), IngestJsonOptions.Default);
        var sent = new SortedSet<string>(StringComparer.Ordinal);
        Collect(JsonSerializer.Deserialize<JsonElement>(json), "", sent);

        Assert.Equal(expected.Order(StringComparer.Ordinal), sent);

        // Compared by case too, although the sink ignores case: the contract is camelCase.
        var read = SinkMembers(sinkType);
        var unread = sent.Where(p => !read.Contains(p) && !read.Contains(p[..(p.LastIndexOf('.') + 1)] + "*"));
        Assert.Equal(notReadBySink ?? [], unread);
    }

    private static HashSet<string> SinkMembers(string type)
    {
        var members = File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "Fixtures", "sink-request-members.txt"))
            .SkipWhile(l => l != $"[{type}]").Skip(1).TakeWhile(l => !l.StartsWith('['))
            .ToHashSet(StringComparer.Ordinal);
        Assert.NotEmpty(members);
        return members;
    }

    private static void Collect(JsonElement e, string prefix, ISet<string> into)
    {
        foreach (var p in e.EnumerateObject())
        {
            var isArray = p.Value.ValueKind == JsonValueKind.Array;
            var path = prefix + p.Name + (isArray ? "[]" : "");
            into.Add(path);
            var value = isArray ? p.Value[0] : p.Value;
            if (value.ValueKind == JsonValueKind.Object) Collect(value, path + ".", into);
        }
    }

    /// <summary>An instance of <paramref name="type"/> with every property set, lists with one item.</summary>
    private static object Fill(Type type)
    {
        type = Nullable.GetUnderlyingType(type) ?? type;
        if (type == typeof(string)) return "x";
        if (type == typeof(Guid)) return Guid.Parse("11111111-2222-3333-4444-555555555555");
        if (type == typeof(DateTimeOffset)) return DateTimeOffset.UnixEpoch;
        if (type.IsEnum) return Enum.GetValues(type).GetValue(0)!;
        if (type.IsValueType) return Activator.CreateInstance(type)!;
        if (type == typeof(IReadOnlyDictionary<string, string>)) return new Dictionary<string, string> { ["key"] = "x" };
        if (type.IsGenericType && typeof(IEnumerable).IsAssignableFrom(type))
        {
            var item = type.GetGenericArguments()[0];
            var array = Array.CreateInstance(item, 1);
            array.SetValue(Fill(item), 0);
            return array;
        }

        var instance = Activator.CreateInstance(type)!;
        foreach (var p in type.GetProperties(BindingFlags.Public | BindingFlags.Instance))
            if (p.CanWrite && p.GetCustomAttribute<JsonIgnoreAttribute>() is null) p.SetValue(instance, Fill(p.PropertyType));
        return instance;
    }
}
