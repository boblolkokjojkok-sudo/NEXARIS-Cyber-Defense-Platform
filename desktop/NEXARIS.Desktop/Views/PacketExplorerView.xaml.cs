using System.Globalization;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using NEXARIS.Desktop.Models;
using NEXARIS.Desktop.ViewModels;

namespace NEXARIS.Desktop.Views;

public partial class PacketExplorerView : UserControl
{
    private readonly MainViewModel _vm;
    private readonly List<PacketExplorerRow> _allRows = new();
    private bool _loading;
    private bool _initialized;

    public PacketExplorerView(MainViewModel vm)
    {
        InitializeComponent();
        _vm = vm;
        _initialized = true;
        Loaded += async (_, _) => await LoadAsync();
    }

    public async Task LoadAsync()
    {
        if (_loading) return;
        _loading = true;
        try
        {
            StatusText.Text = "Загрузка наблюдаемых записей…";
            var doc = await _vm.GetEndpointAsync("/api/v1/packet-explorer");
            _allRows.Clear();
            if (doc is not null)
            {
                foreach (var item in Enumerate(doc.RootElement))
                {
                    var row = ToRow(item);
                    if (row is not null) _allRows.Add(row);
                }
            }
            ApplyFilter();
        }
        finally { _loading = false; }
    }

    private static IEnumerable<JsonElement> Enumerate(JsonElement root)
    {
        if (root.ValueKind == JsonValueKind.Array) return root.EnumerateArray();
        if (root.ValueKind == JsonValueKind.Object)
        {
            foreach (var key in new[] { "items", "events", "records", "flows" })
                if (root.TryGetProperty(key, out var collection) && collection.ValueKind == JsonValueKind.Array)
                    return collection.EnumerateArray();
        }
        return Enumerable.Empty<JsonElement>();
    }

    private static PacketExplorerRow? ToRow(JsonElement item)
    {
        if (item.ValueKind != JsonValueKind.Object) return null;
        string Get(string key)
        {
            if (!item.TryGetProperty(key, out var value)) return "UNKNOWN";
            if (value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined) return "UNKNOWN";
            var text = value.ToString();
            return string.IsNullOrWhiteSpace(text) ? "UNKNOWN" : text;
        }

        int GetInt(string key)
        {
            if (!item.TryGetProperty(key, out var value)) return 0;
            if (value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var number)) return number;
            if (value.ValueKind == JsonValueKind.String && int.TryParse(value.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed)) return parsed;
            return 0;
        }
        var kind = Get("kind");
        var eventType = Get("event_type");
        if (eventType == "UNKNOWN") eventType = kind;
        var timestamp = FormatTimestamp(item);
        var evidence = item.TryGetProperty("evidence", out var evidenceValue) && evidenceValue.ValueKind == JsonValueKind.Array
            ? string.Join("; ", evidenceValue.EnumerateArray().Take(8).Select(x => x.ToString()))
            : Get("evidence");
        return new PacketExplorerRow
        {
            Kind = kind,
            Timestamp = timestamp,
            Severity = Get("severity"),
            EventType = eventType,
            Source = First(item, "source_ip", "src_ip"),
            Destination = First(item, "destination_ip", "dst_ip"),
            Protocol = First(item, "protocol", "application"),
            SourcePort = GetInt("source_port") != 0 ? GetInt("source_port") : GetInt("src_port"),
            DestinationPort = GetInt("destination_port") != 0 ? GetInt("destination_port") : GetInt("dst_port"),
            Description = First(item, "description", "application", "state"),
            Evidence = evidence
        };
    }

    private static string First(JsonElement item, params string[] keys)
    {
        foreach (var key in keys)
            if (item.TryGetProperty(key, out var value) && !string.IsNullOrWhiteSpace(value.ToString())) return value.ToString();
        return "UNKNOWN";
    }

    private static string FormatTimestamp(JsonElement item)
    {
        foreach (var key in new[] { "timestamp", "created_at", "last_seen" })
        {
            if (!item.TryGetProperty(key, out var value)) continue;
            if (value.ValueKind == JsonValueKind.Number && value.TryGetDouble(out var seconds))
                return DateTimeOffset.FromUnixTimeSeconds((long)seconds).LocalDateTime.ToString("HH:mm:ss", CultureInfo.InvariantCulture);
            if (DateTimeOffset.TryParse(value.ToString(), out var parsed)) return parsed.LocalDateTime.ToString("HH:mm:ss", CultureInfo.InvariantCulture);
        }
        return "UNKNOWN";
    }

    private void ApplyFilter()
    {
        var query = SearchBox.Text.Trim();
        var kind = (KindBox.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "ALL RECORDS";
        var severity = (SeverityBox.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "ALL SEVERITY";
        var filtered = _allRows.Where(row =>
            (kind == "ALL RECORDS" || row.Kind.Replace('_', ' ').Equals(kind, StringComparison.OrdinalIgnoreCase) || row.EventType.Replace('_', ' ').Equals(kind, StringComparison.OrdinalIgnoreCase)) &&
            (severity == "ALL SEVERITY" || row.Severity.Equals(severity, StringComparison.OrdinalIgnoreCase)) &&
            (query.Length == 0 || $"{row.Kind} {row.EventType} {row.Source} {row.Destination} {row.Protocol} {row.Description} {row.Evidence}".Contains(query, StringComparison.OrdinalIgnoreCase)))
            .ToList();
        PacketGrid.ItemsSource = filtered;
        StatusText.Text = _allRows.Count == 0 ? "NO DATA · explorer не получил наблюдаемых записей" : $"OBSERVED · {filtered.Count:N0} из {_allRows.Count:N0} записей · raw payload не хранится";
    }

    private void Filter_Changed(object sender, RoutedEventArgs e)
    {
        if (!_initialized) return;
        ApplyFilter();
    }
    private async void Refresh_Click(object sender, RoutedEventArgs e) => await LoadAsync();
    private void Reset_Click(object sender, RoutedEventArgs e)
    {
        if (!_initialized) return;
        SearchBox.Text = "";
        KindBox.SelectedIndex = 0;
        SeverityBox.SelectedIndex = 0;
        ApplyFilter();
    }

    private void Selection_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (PacketGrid.SelectedItem is not PacketExplorerRow row)
        {
            SelectedType.Text = "Нет выбора";
            SelectedSeverity.Text = "UNKNOWN";
            SelectedTimestamp.Text = "UNKNOWN";
            SelectedEndpoint.Text = "UNKNOWN → UNKNOWN";
            SelectedDescription.Text = "Нет наблюдаемого описания";
            SelectedEvidence.Text = "UNKNOWN";
            return;
        }
        SelectedType.Text = row.EventType;
        SelectedSeverity.Text = $"{row.Kind} · {row.Severity} · {row.Protocol}";
        SelectedTimestamp.Text = row.Timestamp;
        SelectedEndpoint.Text = row.Endpoint;
        SelectedDescription.Text = row.Description;
        SelectedEvidence.Text = string.IsNullOrWhiteSpace(row.Evidence) ? "UNKNOWN" : row.Evidence;
    }
}
