using System.Net;
using System.Text;
using Tamp;
using Tamp.Http;
using Tamp.Ingest.V1;
using Xunit;

namespace Tamp.Ingest.V1.Tests;

/// <summary>
/// Wire-level tests for <see cref="TampIngestClient.PostBuildRunAsync(IngestHierarchy, string, string?, CancellationToken)"/> (spec v1.4 §2.9, TAM-301): the tuple goes
/// in the query string, the body is the event stream byte-for-byte, and the content type is NDJSON (the sink
/// rejects anything else before auth).
/// </summary>
public class BuildRunIngestTests
{
    private static readonly Uri BaseUri = new("https://sink.example.com/");
    private static readonly Secret Token = new("test-token", "prj_test_AAAAAAAAAAAAAAAAAAAAAAAAAAAAA");

    private const string Events =
        "{\"v\":1,\"type\":\"build.started\",\"ts\":\"2026-12-09T15:00:00Z\",\"buildId\":\"b-1\",\"runId\":\"r-1\",\"seq\":1}\n" +
        "{\"v\":1,\"type\":\"build.finished\",\"ts\":\"2026-12-09T15:00:01Z\",\"buildId\":\"b-1\",\"runId\":\"r-1\",\"seq\":2}\n";

    private static (TampIngestClient client, CapturingHandler handler) NewClient()
    {
        var handler = new CapturingHandler();
        return (new TampIngestClient(BaseUri, Token, new HttpClient(handler)), handler);
    }

    private static IngestHierarchy Hierarchy(string? flavor = null, string? pr = null) => new()
    {
        Client = "tamp-build",
        Project = "tamp core",
        Component = "tamp-core",
        ComponentKind = "solution",
        Version = "1.21.1+abc1234",
        CommitSha = "6651019abcdef6651019abcdef6651019abcdef0",
        Branch = "main",
        BuildId = "48372435283",
        Flavor = flavor,
        PullRequestRef = pr,
    };

    [Fact]
    public async Task PostBuildRun_SendsTupleInQuery_BodyVerbatim_AsNdjson()
    {
        var (client, handler) = NewClient();

        await client.PostBuildRunAsync(Hierarchy(), Events);

        var sent = Assert.Single(handler.Sent);
        Assert.Equal(HttpMethod.Post, sent.Method);
        Assert.Equal("/ingest/build-run", sent.Path);
        Assert.Equal("application/x-ndjson", sent.ContentType);
        Assert.Equal("Bearer prj_test_AAAAAAAAAAAAAAAAAAAAAAAAAAAAA", sent.Authorization);
        Assert.Equal(Events, sent.Body);
        Assert.Equal(
            "?client=tamp-build&project=tamp%20core&version=1.21.1%2Babc1234&commitSha=6651019abcdef6651019abcdef6651019abcdef0&branch=main&buildId=48372435283",
            sent.Query);
    }

    [Fact]
    public async Task PostBuildRun_SendsFlavorAndPullRequestRef_WhenSet_AndNeverComponent()
    {
        var (client, handler) = NewClient();

        await client.PostBuildRunAsync(Hierarchy(flavor: "net10", pr: "refs/pull/7/merge"), Events);

        var query = Assert.Single(handler.Sent).Query;
        Assert.Contains("&pullRequestRef=refs%2Fpull%2F7%2Fmerge", query);
        Assert.Contains("&flavor=net10", query);
        Assert.DoesNotContain("component", query, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task PostBuildRun_ParsesTheSinkResponse()
    {
        var (client, _) = NewClient();

        var resp = await client.PostBuildRunAsync(Hierarchy(), Events);

        Assert.Equal(CapturingHandler.ComponentVersionId, resp.ComponentVersionId);
        Assert.Equal(9, resp.LinesRead);
        Assert.Equal(3, resp.LinesIgnored);
        var run = Assert.Single(resp.Runs);
        Assert.Equal("r-1", run.RunId);
        Assert.Equal("b-1", run.BuildId);
        Assert.Equal("succeeded", run.Status);
        Assert.Equal(2, run.Targets);
        Assert.Equal(1234.5, run.DurationMs);
        Assert.False(run.Replaced);
        Assert.Equal("1.2.3", resp.Build!.VersionString);
    }

    [Fact]
    public async Task PostBuildRun_Non2xx_ThrowsWithTheSinkMessage()
    {
        var (client, handler) = NewClient();
        handler.Responder = _ => new HttpResponseMessage(HttpStatusCode.BadRequest)
        {
            Content = new StringContent("malformed event stream: line 3 is not JSON", Encoding.UTF8, "text/plain"),
        };

        var ex = await Assert.ThrowsAsync<ApiException>(() => client.PostBuildRunAsync(Hierarchy(), Events));
        Assert.Equal(HttpStatusCode.BadRequest, ex.StatusCode);
        Assert.Contains("line 3 is not JSON", ex.ResponseBody);
    }

    [Fact]
    public async Task PostBuildRun_WithCiRunUrl_SendsItLast_Escaped()
    {
        var (client, handler) = NewClient();

        await client.PostBuildRunAsync(Hierarchy(), Events, "https://github.com/tamp-build/tamp-syft/actions/runs/48391405986");

        var sent = Assert.Single(handler.Sent);
        Assert.EndsWith("&buildId=48372435283&ciRunUrl=https%3A%2F%2Fgithub.com%2Ftamp-build%2Ftamp-syft%2Factions%2Fruns%2F48391405986", sent.Query);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task PostBuildRun_BlankCiRunUrl_OmitsTheParameter(string? ciRunUrl)
    {
        var (client, handler) = NewClient();

        await client.PostBuildRunAsync(Hierarchy(), Events, ciRunUrl);

        Assert.DoesNotContain("ciRunUrl", Assert.Single(handler.Sent).Query);
    }

    [Theory]
    [InlineData("http://github.com/x/y/actions/runs/1")]
    [InlineData("github.com/x/y/actions/runs/1")]
    [InlineData("https://github.com/x y")]
    [InlineData("file:///etc/passwd")]
    public async Task PostBuildRun_InvalidCiRunUrl_Throws_WithoutSending(string ciRunUrl)
    {
        var (client, handler) = NewClient();

        var ex = await Assert.ThrowsAsync<ArgumentException>(() => client.PostBuildRunAsync(Hierarchy(), Events, ciRunUrl));
        Assert.Equal("ciRunUrl", ex.ParamName);
        Assert.Empty(handler.Sent);
    }

    [Fact]
    public async Task PostBuildRun_CiRunUrlOver512_Throws()
    {
        var (client, _) = NewClient();
        var url = "https://github.com/" + new string('a', 512 - "https://github.com/".Length + 1);

        await Assert.ThrowsAsync<ArgumentException>(() => client.PostBuildRunAsync(Hierarchy(), Events, url));
    }

    [Fact]
    public async Task PostBuildRun_ReadsCiRunUrl_FromRecordedRun()
    {
        var (client, handler) = NewClient();
        handler.Responder = _ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent($$"""{"componentVersionId":"{{CapturingHandler.ComponentVersionId}}","linesRead":3,"linesIgnored":0,"runs":[{"runId":"r1","status":"succeeded","targets":2,"replaced":false,"ciRunUrl":"https://ci.example/run/1"}]}""", Encoding.UTF8, "application/json"),
        };

        var resp = await client.PostBuildRunAsync(Hierarchy(), Events, "https://ci.example/run/1");

        Assert.Equal("https://ci.example/run/1", Assert.Single(resp.Runs).CiRunUrl);
    }

    [Fact]
    public async Task PostBuildRun_NullHierarchy_Throws_WithoutSending()
    {
        var (client, handler) = NewClient();

        await Assert.ThrowsAsync<ArgumentNullException>(() => client.PostBuildRunAsync(null!, Events));
        Assert.Empty(handler.Sent);
    }

    [Fact]
    public async Task PostBuildRun_EmptySuccessBody_ThrowsApiException()
    {
        var (client, handler) = NewClient();
        handler.Responder = _ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("", Encoding.UTF8, "application/json") };

        var ex = await Assert.ThrowsAsync<ApiException>(() => client.PostBuildRunAsync(Hierarchy(), Events));
        Assert.Contains("response was empty", ex.Message);
    }

    [Fact]
    public async Task PostBuildRun_NullJsonBody_ThrowsApiException()
    {
        var (client, handler) = NewClient();
        handler.Responder = _ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("null", Encoding.UTF8, "application/json") };

        var ex = await Assert.ThrowsAsync<ApiException>(() => client.PostBuildRunAsync(Hierarchy(), Events));
        Assert.Contains("deserialized to null", ex.Message);
    }

    [Fact]
    public async Task PostBuildRun_ResponseWithoutRuns_ReadsAsEmpty()
    {
        var (client, handler) = NewClient();
        handler.Responder = _ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent($$"""{"componentVersionId":"{{CapturingHandler.ComponentVersionId}}","linesRead":0,"linesIgnored":0}""", Encoding.UTF8, "application/json"),
        };

        var resp = await client.PostBuildRunAsync(Hierarchy(), Events);

        Assert.Empty(resp.Runs);
        Assert.Null(resp.Build);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public async Task PostBuildRun_RejectsAnEmptyStream_WithoutSending(string events)
    {
        var (client, handler) = NewClient();

        await Assert.ThrowsAsync<ArgumentException>(() => client.PostBuildRunAsync(Hierarchy(), events));
        Assert.Empty(handler.Sent);
    }
}
