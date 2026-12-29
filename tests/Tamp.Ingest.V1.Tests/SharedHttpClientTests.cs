using System.Net;
using Tamp;
using Xunit;

namespace Tamp.Ingest.V1.Tests;

/// <summary>
/// Clients that share one <see cref="HttpClient"/> each send to their own sink with their own token. With Tamp.Http
/// before 0.3.1, the later clients' requests went to the first client's sink (tamp-build/tamp-http#19).
/// </summary>
public class SharedHttpClientTests
{
    private static readonly IngestHierarchy Build = new() { Client = "c", Project = "p", Component = "comp", Version = "v" };

    [Fact]
    public async Task Two_Clients_On_One_HttpClient_Each_Reach_Their_Own_Sink_With_Their_Own_Token()
    {
        var handler = new CapturingHandler();
        using var http = new HttpClient(handler);
        using var first = new TampIngestClient(new Uri("https://first.example.com"), new Secret("first", "made-up-first"), http);
        using var second = new TampIngestClient(new Uri("https://second.example.com"), new Secret("second", "made-up-second"), http);

        // One call through each way of sending: raw POST, JSON POST and GET.
        foreach (var client in new[] { first, second })
        {
            await client.PostBuildRunAsync(Build, "{}");
            await client.PostScanRunsAsync(new ScanRunsIngestRequest { Client = "c", Project = "p", Component = "comp", Version = "v", Receipts = [] });
            handler.Responder = _ => new HttpResponseMessage(HttpStatusCode.NotFound);
            Assert.Null(await client.ReadBuildEvidenceAsync("6651019"));
            handler.Responder = CapturingHandler.SinkResponse;
        }

        Assert.Equal(6, handler.Sent.Count);
        Assert.All(handler.Sent.Take(3), r => Assert.Equal(("first.example.com", "Bearer made-up-first"), (r.Uri.Host, r.Authorization)));
        Assert.All(handler.Sent.Skip(3), r => Assert.Equal(("second.example.com", "Bearer made-up-second"), (r.Uri.Host, r.Authorization)));
    }

    [Fact]
    public async Task An_Injected_HttpClient_Is_Not_Modified()
    {
        using var http = new HttpClient(new CapturingHandler());
        using var client = new TampIngestClient(new Uri("https://sink.example.com"), new Secret("t", "made-up"), http);
        await client.PostBuildRunAsync(Build, "{}");

        Assert.Null(http.BaseAddress);
        Assert.Empty(http.DefaultRequestHeaders);
    }
}
