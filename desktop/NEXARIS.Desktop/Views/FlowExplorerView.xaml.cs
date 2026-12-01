using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using NEXARIS.Desktop.Models;
using NEXARIS.Desktop.ViewModels;

namespace NEXARIS.Desktop.Views;

public partial class FlowExplorerView : UserControl
{
    private readonly MainViewModel _vm;
    private readonly List<FlowExplorerRow> _allRows = new();
    private bool _loading;
    private bool _initialized;
    private bool _viewLoaded;

    public FlowExplorerView(MainViewModel vm)
    {
        InitializeComponent();
        _vm = vm;
        _initialized = true;
        Loaded += LoadedAsync;
    }

    private async void LoadedAsync(object sender, RoutedEventArgs e)
    {
        _viewLoaded = true;
        try
        {
            await LoadAsync();
        }
        catch (Exception ex)
        {
            StatusText.Text = $"FLOW DATA ERROR · {ex.GetType().Name}";
        }
    }

    public async Task LoadAsync()
    {
        if (_loading) return;
        _loading = true;
        try
        {
            StatusText.Text = "Загрузка наблюдаемых потоков…";
            var doc = await _vm.GetEndpointAsync("/api/v1/flows");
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
            if (doc is null)
                StatusText.Text = "NO DATA · API не вернул корректный список потоков";
        }
        catch (JsonException)
        {
            _allRows.Clear();
            ApplyFilter();
            StatusText.Text = "FLOW DATA ERROR · некорректный JSON от API";
        }
        catch (Exception ex)
        {
            _allRows.Clear();
            ApplyFilter();
            StatusText.Text = $"FLOW DATA ERROR · {ex.GetType().Name}";
        }
        finally { _loading = false; }
    }

    private static IEnumerable<JsonElement> Enumerate(JsonElement root)
    {
        if (root.ValueKind == JsonValueKind.Array) return root.EnumerateArray();
        if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("flows", out var flows) && flows.ValueKind == JsonValueKind.Array)
            return flows.EnumerateArray();
        return Enumerable.Empty<JsonElement>();
    }

    private static FlowExplorerRow? ToRow(JsonElement item)
    {
        if (item.ValueKind != JsonValueKind.Object) return null;
        string Get(string key)
        {
            if (!item.TryGetProperty(key, out var value) || value.ValueKind == JsonValueKind.Null || value.ValueKind == JsonValueKind.Undefined)
                return "UNKNOWN";
            var text = value.ToString();
            return string.IsNullOrWhiteSpace(text) ? "UNKNOWN" : text;
        }
        int GetInt(string key)
        {
            if (!item.TryGetProperty(key, out var value)) return 0;
            if (value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var n)) return n;
            return int.TryParse(value.ToString(), out var parsed) ? parsed : 0;
        }
        long GetLong(string key)
        {
            if (!item.TryGetProperty(key, out var value) || value.ValueKind == JsonValueKind.Null || value.ValueKind == JsonValueKind.Undefined) return 0;
            if (value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var n)) return n;
            return long.TryParse(value.ToString(), out var parsed) ? parsed : 0;
        }
        double GetDouble(string key)
        {
            if (!item.TryGetProperty(key, out var value) || value.ValueKind == JsonValueKind.Null || value.ValueKind == JsonValueKind.Undefined) return -1;
            if (value.ValueKind == JsonValueKind.Number && value.TryGetDouble(out var n)) return n;
            return double.TryParse(value.ToString(), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var parsed) ? parsed : -1;
        }
        var src = Get("src_ip");
        var dst = Get("dst_ip");
        return new FlowExplorerRow
        {
            FlowId = Get("flow_id"), Protocol = Get("protocol"), Source = src, Destination = dst,
            SourcePort = GetInt("src_port"), DestinationPort = GetInt("dst_port"), State = Get("state"),
            Application = Get("application"), ProcessName = Get("process_name"), ProcessId = GetLong("process_id"),
            TlsSni = Get("tls_sni"), Duration = GetDouble("duration"), Packets = GetLong("packets"), Bytes = GetLong("bytes"),
            TxPackets = GetLong("tx_packets"), TxBytes = GetLong("tx_bytes"), RxPackets = GetLong("rx_packets"), RxBytes = GetLong("rx_bytes")
        };
    }

    private void ApplyFilter()
    {
        var query = SearchBox.Text.Trim();
        var protocol = (ProtocolBox.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "ALL PROTOCOLS";
        var state = (StateBox.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "ALL STATES";
        var filtered = _allRows.Where(row =>
            (protocol == "ALL PROTOCOLS" || row.Protocol.Equals(protocol, StringComparison.OrdinalIgnoreCase)) &&
            (state == "ALL STATES" || row.State.Equals(state, StringComparison.OrdinalIgnoreCase)) &&
            (query.Length == 0 || $"{row.FlowId} {row.Source} {row.Destination} {row.SourcePort} {row.DestinationPort} {row.Application} {row.ProcessName} {row.ProcessId} {row.TlsSni}".Contains(query, StringComparison.OrdinalIgnoreCase)))
            .OrderByDescending(x => x.Bytes).ToList();
        FlowGrid.ItemsSource = filtered;
        StatusText.Text = _allRows.Count == 0 ? "NO DATA · потоки пока не наблюдаются" : $"OBSERVED · {filtered.Count:N0} из {_allRows.Count:N0} потоков";
    }

    private void Filter_Changed(object sender, RoutedEventArgs e)
    {
        if (!_initialized || !_viewLoaded || SearchBox is null || ProtocolBox is null || StateBox is null) return;
        ApplyFilter();
    }
    private async void Refresh_Click(object sender, RoutedEventArgs e) => await LoadAsync();
    private void Reset_Click(object sender, RoutedEventArgs e)
    {
        if (!_initialized || !_viewLoaded) return;
        SearchBox.Text = "";
        ProtocolBox.SelectedIndex = 0;
        StateBox.SelectedIndex = 0;
        ApplyFilter();
    }

    private void Selection_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (!_viewLoaded || FlowGrid is null) return;
        if (FlowGrid.SelectedItem is not FlowExplorerRow row)
        {
            SelectedEndpoint.Text = "Нет выбора";
            SelectedProtocol.Text = "UNKNOWN";
            SelectedId.Text = "UNKNOWN";
            SelectedState.Text = "UNKNOWN";
            SelectedTraffic.Text = "0 packets · 0 B";
            SelectedProcess.Text = "UNKNOWN";
            SelectedTls.Text = "UNKNOWN";
            SelectedDuration.Text = "UNKNOWN";
            SelectedDirection.Text = "TX 0 pkts / 0 B · RX 0 pkts / 0 B";
            return;
        }
        SelectedEndpoint.Text = row.EndpointWithPorts;
        SelectedProtocol.Text = row.Protocol;
        SelectedId.Text = row.FlowId;
        SelectedState.Text = $"{row.State} · {row.Application}";
        SelectedTraffic.Text = $"{row.Packets:N0} packets · {row.FormattedBytes}";
    }
    private void CopyFlowId_Click(object sender, RoutedEventArgs e)
    {
        if (FlowGrid.SelectedItem is not FlowExplorerRow row || string.IsNullOrWhiteSpace(row.FlowId) || row.FlowId == "UNKNOWN")
        {
            StatusText.Text = "NO FLOW SELECTED";
            return;
        }
        try
        {
            Clipboard.SetText(row.FlowId);
            StatusText.Text = "FLOW ID СКОПИРОВАН · наблюдаемый идентификатор";
        }
        catch
        {
            StatusText.Text = "CLIPBOARD UNAVAILABLE";
        }
    }

    private void ClearSelection_Click(object sender, RoutedEventArgs e)
    {
        FlowGrid.SelectedItem = null;
        ShowEmptySelection();
        StatusText.Text = _allRows.Count == 0 ? "NO DATA" : $"OBSERVED · {_allRows.Count} потоков";
    }

    private void ShowEmptySelection()
    {
        SelectedEndpoint.Text = "Нет выбора";
        SelectedProtocol.Text = "UNKNOWN";
        SelectedId.Text = "UNKNOWN";
        SelectedState.Text = "UNKNOWN";
        SelectedTraffic.Text = "0 packets · 0 B";
        SelectedDirection.Text = "TX 0 pkts / 0 B · RX 0 pkts / 0 B";
        SelectedDuration.Text = "UNKNOWN";
        SelectedProcess.Text = "UNKNOWN";
        SelectedTls.Text = "UNKNOWN";
    }

}
