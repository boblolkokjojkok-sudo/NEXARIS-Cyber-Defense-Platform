namespace NEXARIS.Desktop.Models;

public sealed record TrafficSample(
    DateTime Time,
    double PacketsPerSecond,
    double BytesPerSecond,
    double SmoothedPacketsPerSecond,
    double SmoothedBytesPerSecond);
