namespace NEXARIS.Desktop.Models;

public sealed record InterfaceInfo(int Index, string Name, string Description, string Ip, string Type)
{
    public string DisplayName => string.IsNullOrWhiteSpace(Description) || Description == Name
        ? $"{Type} · {Name} · {Ip}"
        : $"{Type} · {Description} · {Ip}";
}
