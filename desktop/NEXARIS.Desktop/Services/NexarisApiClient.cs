using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace NEXARIS.Desktop.Services;

public sealed class NexarisApiClient : IDisposable
{
    private readonly HttpClient _http;
    private readonly string _baseUrl;

    public NexarisApiClient(string baseUrl = "http://127.0.0.1:8765")
    {
        _baseUrl = baseUrl.TrimEnd('/');
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(2.5) };
        var token = Environment.GetEnvironmentVariable("NEXARIS_API_TOKEN");
        if (!string.IsNullOrWhiteSpace(token))
            _http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
    }

    public async Task<JsonDocument?> GetAsync(string endpoint, CancellationToken cancellationToken = default)
    {
        try
        {
            using var response = await _http.GetAsync(_baseUrl + endpoint, cancellationToken);
            if (!response.IsSuccessStatusCode) return null;
            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
            return await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken);
        }
        catch (HttpRequestException) { return null; }
        catch (JsonException) { return null; }
        catch (InvalidOperationException) { return null; }
        catch (TaskCanceledException) when (!cancellationToken.IsCancellationRequested) { return null; }
    }

    public Task<JsonDocument?> GetHealthAsync(CancellationToken ct = default) => GetAsync("/api/v1/health", ct);
    public Task<JsonDocument?> GetDashboardAsync(CancellationToken ct = default) => GetAsync("/api/v1/dashboard", ct);
    public Task<JsonDocument?> GetAlertsAsync(CancellationToken ct = default) => GetAsync("/api/v1/alerts", ct);
    public Task<JsonDocument?> GetIncidentsAsync(CancellationToken ct = default) => GetAsync("/api/v1/incidents", ct);
    public Task<JsonDocument?> GetFlowsAsync(CancellationToken ct = default) => GetAsync("/api/v1/flows", ct);
    public Task<JsonDocument?> GetPacketExplorerAsync(CancellationToken ct = default) => GetAsync("/api/v1/packet-explorer", ct);
    public Task<JsonDocument?> GetHostsAsync(CancellationToken ct = default) => GetAsync("/api/v1/hosts", ct);

    public Task<JsonDocument?> GetInterfacesAsync(CancellationToken ct = default) => GetAsync("/api/v1/interfaces", ct);
    public Task<JsonDocument?> GetCaptureAsync(CancellationToken ct = default) => GetAsync("/api/v1/capture", ct);

    public async Task<JsonDocument?> PostAsync(string endpoint, object payload, CancellationToken cancellationToken = default)
    {
        try
        {
            var json = JsonSerializer.Serialize(payload);
            using var content = new StringContent(json, Encoding.UTF8, "application/json");
            using var response = await _http.PostAsync(_baseUrl + endpoint, content, cancellationToken);
            if (!response.IsSuccessStatusCode) return null;
            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
            return await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken);
        }
        catch (HttpRequestException) { return null; }
        catch (JsonException) { return null; }
        catch (InvalidOperationException) { return null; }
        catch (TaskCanceledException) when (!cancellationToken.IsCancellationRequested) { return null; }
    }

    public void Dispose() => _http.Dispose();
}
