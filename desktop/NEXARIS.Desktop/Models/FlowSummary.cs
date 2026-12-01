namespace NEXARIS.Desktop.Models;

public sealed record FlowSummary(string Source, string Destination, string Protocol, string State, string Application, long Packets, long Bytes)
{
    public string Endpoint => $"{Source} → {Destination}";
    public string FormattedBytes => Bytes switch
    {
        < 1024 => $"{Bytes:N0} B",
        < 1024L * 1024 => $"{Bytes / 1024d:N1} KB",
        < 1024L * 1024 * 1024 => $"{Bytes / (1024d * 1024d):N1} MB",
        _ => $"{Bytes / (1024d * 1024d * 1024d):N2} GB"
    };
    public string FormattedPackets => Packets.ToString("N0");
}
