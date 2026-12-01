namespace NEXARIS.Desktop.Models;

public sealed record SeverityStat(string Name, long Count, double Ratio)
{
    public string FormattedCount => Count.ToString("N0");
}
