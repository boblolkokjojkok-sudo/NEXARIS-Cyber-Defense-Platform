using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using NEXARIS.Desktop.ViewModels;

namespace NEXARIS.Desktop.Views;

public partial class HostExplorerView : UserControl
{
    private readonly MainViewModel _vm;
    private readonly List<HostRow> _all = new();
    private bool _loading;
    private bool _initialized;
    private bool _viewLoaded;

    public HostExplorerView(MainViewModel vm)
    {
        InitializeComponent();
        _vm = vm;
        _initialized = true;
        Loaded += async (_, _) =>
        {
            _viewLoaded = true;
            await LoadAsync();
        };
        Unloaded += (_, _) => _viewLoaded = false;
    }

    private async void Refresh_Click(object sender, RoutedEventArgs e) => await LoadAsync();

    public async Task LoadAsync()
    {
        if (!_initialized || _loading) return;

        _loading = true;
        try
        {
            if (StatusText is not null)
                StatusText.Text = "Загрузка узлов…";

            _all.Clear();
            var doc = await _vm.GetEndpointAsync("/api/v1/hosts");

            if (doc is not null)
            {
                var root = doc.RootElement;
                IEnumerable<JsonElement> items =
                    root.ValueKind == JsonValueKind.Array
                        ? root.EnumerateArray()
                        : root.ValueKind == JsonValueKind.Object &&
                          root.TryGetProperty("hosts", out var h) &&
                          h.ValueKind == JsonValueKind.Array
                            ? h.EnumerateArray()
                            : Enumerable.Empty<JsonElement>();

                foreach (var x in items)
                {
                    var row = HostRow.From(x);
                    if (row is not null)
                        _all.Add(row);
                }
            }

            ApplyFilter();

            if (StatusText is not null)
                StatusText.Text = _all.Count == 0
                    ? "NO DATA · наблюдаемые узлы отсутствуют"
                    : $"OBSERVED · {_all.Count:N0} узлов";
        }
        catch (Exception ex)
        {
            _all.Clear();
            ApplyFilter();

            if (StatusText is not null)
                StatusText.Text = $"HOST DATA ERROR · {ex.GetType().Name}";
        }
        finally
        {
            _loading = false;
        }
    }

    private void Filter_Changed(object sender, RoutedEventArgs e)
    {
        if (!_initialized || !_viewLoaded || _loading) return;
        ApplyFilter();
    }

    private void ApplyFilter()
    {
        if (!_initialized || !_viewLoaded ||
            SearchBox is null || TypeBox is null || HostGrid is null)
            return;

        var query = SearchBox.Text?.Trim() ?? string.Empty;
        var type = (TypeBox.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "ALL HOSTS";

        var filtered = _all
            .Where(x =>
                (query.Length == 0 ||
                 x.SearchText.Contains(query, StringComparison.OrdinalIgnoreCase)) &&
                (type == "ALL HOSTS" ||
                 x.Type.Equals(type, StringComparison.OrdinalIgnoreCase)))
            .ToList();

        HostGrid.ItemsSource = filtered;
    }

    private void Selection_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (!_initialized || !_viewLoaded || HostGrid is null) return;

        if (HostGrid.SelectedItem is not HostRow row)
            return;

        if (SelectedAddress is not null) SelectedAddress.Text = row.Address;
        if (SelectedType is not null) SelectedType.Text = row.Type;
        if (SelectedId is not null) SelectedId.Text = row.HostId;
        if (SelectedTraffic is not null) SelectedTraffic.Text = $"{row.Packets:N0} packets · {row.FormattedBytes}";
        if (SelectedFlows is not null) SelectedFlows.Text = row.Flows.ToString("N0");
        if (SelectedIdentity is not null) SelectedIdentity.Text = row.Identity;
    }

    private sealed class HostRow
    {
        public string Address { get; init; } = "UNKNOWN";
        public string Type { get; init; } = "UNKNOWN";
        public string HostId { get; init; } = "UNKNOWN";
        public string Identity { get; init; } = "UNKNOWN";
        public long Flows { get; init; }
        public long Packets { get; init; }
        public long Bytes { get; init; }

        public string SearchText => $"{Address} {Type} {HostId} {Identity}";

        public string FormattedBytes =>
            Bytes < 1024 ? $"{Bytes:N0} B" :
            Bytes < 1048576 ? $"{Bytes / 1024d:N1} KB" :
            Bytes < 1073741824 ? $"{Bytes / 1048576d:N1} MB" :
            $"{Bytes / 1073741824d:N2} GB";

        public static HostRow? From(JsonElement x)
        {
            if (x.ValueKind != JsonValueKind.Object) return null;

            static string S(JsonElement element, string key)
            {
                if (!element.TryGetProperty(key, out var value) ||
                    value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
                    return "UNKNOWN";

                var text = value.ToString();
                return string.IsNullOrWhiteSpace(text) ? "UNKNOWN" : text;
            }

            static long L(JsonElement element, string key)
            {
                if (!element.TryGetProperty(key, out var value) ||
                    value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
                    return 0;

                if (value.ValueKind == JsonValueKind.Number &&
                    value.TryGetInt64(out var number))
                    return number;

                return long.TryParse(value.ToString(), out var parsed) ? parsed : 0;
            }

            var address = S(x, "ip");
            if (address == "UNKNOWN")
                address = S(x, "address");

            var hostname = S(x, "hostname");
            var mac = S(x, "mac");

            return new HostRow
            {
                Address = address,
                Type = S(x, "type"),
                HostId = S(x, "host_id"),
                Identity = hostname != "UNKNOWN" ? hostname : mac,
                Flows = L(x, "flows"),
                Packets = L(x, "packets"),
                Bytes = L(x, "bytes")
            };
        }
    }
}
