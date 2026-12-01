namespace NEXARIS.Desktop.Models;

public sealed class PacketExplorerRow
{
    public string Kind { get; init; } = "UNKNOWN";
    public string Timestamp { get; init; } = "UNKNOWN";
    public string Severity { get; init; } = "UNKNOWN";
    public string EventType { get; init; } = "UNKNOWN";
    public string Source { get; init; } = "UNKNOWN";
    public string Destination { get; init; } = "UNKNOWN";
    public string Protocol { get; init; } = "UNKNOWN";
    public int SourcePort { get; init; }
    public int DestinationPort { get; init; }
    public string Description { get; init; } = "";
    public string Evidence { get; init; } = "";
    public string Endpoint => $"{Source}:{SourcePort} → {Destination}:{DestinationPort}";
}
