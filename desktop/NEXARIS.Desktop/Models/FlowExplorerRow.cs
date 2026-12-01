namespace NEXARIS.Desktop.Models;

public sealed class FlowExplorerRow
{
    public string FlowId { get; init; } = "UNKNOWN";
    public string Protocol { get; init; } = "UNKNOWN";
    public string Endpoint { get; init; } = "UNKNOWN → UNKNOWN";
    public string Source { get; init; } = "UNKNOWN";
    public string Destination { get; init; } = "UNKNOWN";
    public int SourcePort { get; init; }
    public int DestinationPort { get; init; }
    public string State { get; init; } = "UNKNOWN";
    public string Application { get; init; } = "UNKNOWN";
    public string ProcessName { get; init; } = "UNKNOWN";
    public long ProcessId { get; init; }
    public string TlsSni { get; init; } = "UNKNOWN";
    public double Duration { get; init; }
    public long Packets { get; init; }
    public long Bytes { get; init; }
    public long TxPackets { get; init; }
    public long TxBytes { get; init; }
    public long RxPackets { get; init; }
    public long RxBytes { get; init; }

    public string FormattedBytes => Bytes switch
    {
        < 1024 => $"{Bytes:N0} B",
        < 1024L * 1024 => $"{Bytes / 1024d:N1} KB",
        < 1024L * 1024 * 1024 => $"{Bytes / (1024d * 1024d):N1} MB",
        _ => $"{Bytes / (1024d * 1024d * 1024d):N2} GB"
    };

    public string FormattedDuration => Duration < 0 ? "UNKNOWN" : Duration < 1 ? $"{Duration * 1000d:N0} ms" : $"{Duration:N2} s";
    public string FormattedProcess => ProcessId > 0 ? $"{ProcessName} · PID {ProcessId:N0}" : ProcessName;
    public string EndpointWithPorts => $"{Source}:{SourcePort} → {Destination}:{DestinationPort}";
}
