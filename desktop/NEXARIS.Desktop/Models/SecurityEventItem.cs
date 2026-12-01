using System.Text.Json;

namespace NEXARIS.Desktop.Models;

public sealed class SecurityEventItem
{
    public string Time { get; init; } = "UNKNOWN";
    public string Severity { get; init; } = "UNKNOWN";
    public string EventType { get; init; } = "UNKNOWN";
    public string Source { get; init; } = "UNKNOWN";
    public string Destination { get; init; } = "UNKNOWN";
    public string Evidence { get; init; } = "";

    public static SecurityEventItem FromJson(JsonElement item)
    {
        var timestamp = Read(item, "timestamp", "created_at");
        var time = "UNKNOWN";
        if (double.TryParse(timestamp, out var seconds) && seconds > 0)
        {
            try { time = DateTimeOffset.FromUnixTimeSeconds((long)seconds).ToLocalTime().ToString("HH:mm:ss"); }
            catch { /* keep UNKNOWN */ }
        }

        var evidence = "";
        if (item.TryGetProperty("evidence", out var ev) && ev.ValueKind == JsonValueKind.Array)
            evidence = string.Join("; ", ev.EnumerateArray().Select(x => x.ToString()).Where(x => !string.IsNullOrWhiteSpace(x)));

        return new SecurityEventItem
        {
            Time = time,
            Severity = Read(item, "severity", "risk_label"),
            EventType = Read(item, "event_type", "kind"),
            Source = Read(item, "source_ip", "src_ip"),
            Destination = Read(item, "destination_ip", "dst_ip"),
            Evidence = evidence,
        };
    }

    private static string Read(JsonElement item, params string[] names)
    {
        foreach (var name in names)
            if (item.TryGetProperty(name, out var value) && value.ValueKind is not JsonValueKind.Null and not JsonValueKind.Undefined)
                return value.ToString();
        return "UNKNOWN";
    }
}
