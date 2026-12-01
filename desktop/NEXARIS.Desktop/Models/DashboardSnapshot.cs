using System.Globalization;
using System.Text.Json;

namespace NEXARIS.Desktop.Models;

public sealed class DashboardSnapshot
{
    public JsonElement Raw { get; init; }

    public string Packets => Value("packets");
    public string Bytes => Value("bytes");
    public string RxPackets => Value("rx_packets");
    public string TxPackets => Value("tx_packets");
    public string RxBytes => Value("rx_bytes");
    public string TxBytes => Value("tx_bytes");
    public string Flows => Value("flows");
    public string Alerts => Value("alerts");
    public string NewAlerts => Value("new_alerts");
    public string HighAlerts => Value("high_alerts");
    public string Incidents => Value("incidents");
    public string SecurityEvents => Value("security_events_total");
    public string Hosts => Value("hosts");
    public string ActiveFlows => Value("active_flows");
    public string OpenIncidents => Value("open_incidents");
    public string CaptureStatus => Value("capture_status");
    public string CaptureMode => Value("capture_mode");
    public string CaptureInterface => Value("capture_interface");
    public string LocalIp => Value("local_ip");
    public string SessionId => Value("session_id");
    public bool CaptureActive => BoolValue("capture_active");
    public string TelemetryState => HasObservedData ? "REAL / OBSERVED" : "NO DATA";

    public IReadOnlyList<ProtocolStat> Protocols
    {
        get
        {
            if (Raw.ValueKind != JsonValueKind.Object || !Raw.TryGetProperty("protocols", out var protocols) || protocols.ValueKind != JsonValueKind.Object)
                return Array.Empty<ProtocolStat>();

            var values = protocols.EnumerateObject()
                .Select(p => new { Name = p.Name, Count = LongValue(p.Value) })
                .Where(p => p.Count >= 0)
                .OrderByDescending(p => p.Count)
                .Take(8)
                .ToList();
            var max = values.Count == 0 ? 1d : Math.Max(1, values.Max(p => p.Count));
            return values.Select(p => new ProtocolStat(p.Name, p.Count, p.Count / max, FormatNumber(p.Count))).ToList();
        }
    }


    public IReadOnlyList<SeverityStat> SeveritySummary
    {
        get
        {
            if (Raw.ValueKind != JsonValueKind.Object || !Raw.TryGetProperty("security_events", out var events) || events.ValueKind != JsonValueKind.Object)
                return Array.Empty<SeverityStat>();
            var values = events.EnumerateObject()
                .Select(p => new { Name = p.Name.ToUpperInvariant(), Count = LongValue(p.Value) })
                .Where(p => p.Count >= 0)
                .OrderByDescending(p => p.Count)
                .ToList();
            var max = values.Count == 0 ? 1d : Math.Max(1, values.Max(p => p.Count));
            return values.Select(p => new SeverityStat(p.Name, p.Count, p.Count / max)).ToList();
        }
    }

    public bool HasObservedData =>
        Raw.ValueKind == JsonValueKind.Object &&
        Raw.TryGetProperty("packets", out _) &&
        Raw.TryGetProperty("bytes", out _);

    public string FormattedBytes => HasObservedData ? FormatBytes(LongValue("bytes")) : "UNKNOWN";
    public string FormattedPackets => HasObservedData ? FormatNumber(LongValue("packets")) : "UNKNOWN";
    public string FormattedFlows => HasObservedData ? FormatNumber(LongValue("flows")) : "UNKNOWN";
    public string FormattedHosts => HasObservedData ? FormatNumber(LongValue("hosts")) : "UNKNOWN";
    public string FormattedAlerts => HasObservedData ? FormatNumber(LongValue("alerts")) : "UNKNOWN";
    public string FormattedIncidents => HasObservedData ? FormatNumber(LongValue("incidents")) : "UNKNOWN";

    private string Value(string name)
    {
        if (Raw.ValueKind == JsonValueKind.Object && Raw.TryGetProperty(name, out var value))
            return value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined ? "UNKNOWN" : value.ToString();
        return "UNKNOWN";
    }

    private bool BoolValue(string name)
    {
        return Raw.ValueKind == JsonValueKind.Object && Raw.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.True;
    }

    private long LongValue(string name)
    {
        if (Raw.ValueKind == JsonValueKind.Object && Raw.TryGetProperty(name, out var value))
            return LongValue(value);
        return 0;
    }

    private static long LongValue(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var n)) return n;
        return long.TryParse(value.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) ? parsed : 0;
    }

    private static string FormatNumber(long value) => value.ToString("N0", CultureInfo.InvariantCulture);

    private static string FormatBytes(long value)
    {
        if (value < 1024) return $"{value:N0} B";
        if (value < 1024 * 1024) return $"{value / 1024d:N1} KB";
        if (value < 1024L * 1024 * 1024) return $"{value / (1024d * 1024d):N1} MB";
        return $"{value / (1024d * 1024d * 1024d):N2} GB";
    }
}
