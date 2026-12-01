using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using NEXARIS.Desktop.ViewModels;

namespace NEXARIS.Desktop.Views;

public partial class SecurityEventExplorerView : UserControl
{
    private readonly MainViewModel _vm;
    private readonly List<EventRow> _all = new();
    private bool _loading;
    private bool _initialized;
    private bool _viewLoaded;

    public SecurityEventExplorerView(MainViewModel vm)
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
                StatusText.Text = "Загрузка событий…";

            _all.Clear();
            var document = await _vm.GetEndpointAsync("/api/v1/events/timeline");

            if (document is not null &&
                document.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in document.RootElement.EnumerateArray())
                {
                    var row = EventRow.From(item);
                    if (row is not null)
                        _all.Add(row);
                }
            }

            BuildKinds();
            ApplyFilter();

            if (StatusText is not null)
                StatusText.Text = _all.Count == 0
                    ? "NO DATA · наблюдаемые события отсутствуют"
                    : $"OBSERVED · {_all.Count:N0} событий";
        }
        catch (Exception ex)
        {
            _all.Clear();
            ApplyFilter();

            if (StatusText is not null)
                StatusText.Text = $"EVENT DATA ERROR · {ex.GetType().Name}";
        }
        finally
        {
            _loading = false;
        }
    }

    private void BuildKinds()
    {
        if (!_initialized || !_viewLoaded || KindBox is null) return;

        var selected =
            (KindBox.SelectedItem as ComboBoxItem)?.Content?.ToString()
            ?? "ALL TYPES";

        KindBox.Items.Clear();
        KindBox.Items.Add(new ComboBoxItem
        {
            Content = "ALL TYPES",
            IsSelected = selected == "ALL TYPES"
        });

        foreach (var kind in _all
                     .Select(x => x.EventType)
                     .Where(x => x != "UNKNOWN")
                     .Distinct(StringComparer.OrdinalIgnoreCase)
                     .OrderBy(x => x)
                     .Take(40))
        {
            KindBox.Items.Add(new ComboBoxItem
            {
                Content = kind,
                IsSelected = kind.Equals(selected, StringComparison.OrdinalIgnoreCase)
            });
        }

        if (KindBox.SelectedIndex < 0)
            KindBox.SelectedIndex = 0;
    }

    private void Filter_Changed(object sender, RoutedEventArgs e)
    {
        if (!_initialized || !_viewLoaded || _loading) return;
        ApplyFilter();
    }

    private void ApplyFilter()
    {
        if (!_initialized || !_viewLoaded ||
            SearchBox is null || SeverityBox is null ||
            KindBox is null || EventGrid is null)
            return;

        var query = SearchBox.Text?.Trim() ?? string.Empty;
        var severity =
            (SeverityBox.SelectedItem as ComboBoxItem)?.Content?.ToString()
            ?? "ALL SEVERITIES";
        var kind =
            (KindBox.SelectedItem as ComboBoxItem)?.Content?.ToString()
            ?? "ALL TYPES";

        var filtered = _all
            .Where(x =>
                (query.Length == 0 ||
                 x.SearchText.Contains(query, StringComparison.OrdinalIgnoreCase)) &&
                (severity == "ALL SEVERITIES" ||
                 x.Severity.Equals(severity, StringComparison.OrdinalIgnoreCase)) &&
                (kind == "ALL TYPES" ||
                 x.EventType.Equals(kind, StringComparison.OrdinalIgnoreCase)))
            .ToList();

        EventGrid.ItemsSource = filtered;
    }

    private void Selection_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (!_initialized || !_viewLoaded || EventGrid is null) return;

        if (EventGrid.SelectedItem is not EventRow row)
            return;

        if (SelectedType is not null) SelectedType.Text = row.EventType;
        if (SelectedSeverity is not null) SelectedSeverity.Text = row.Severity;
        if (SelectedId is not null) SelectedId.Text = row.EventId;
        if (SelectedEndpoints is not null) SelectedEndpoints.Text = row.Endpoints;
        if (SelectedDescription is not null) SelectedDescription.Text = row.Description;
        if (SelectedEvidence is not null) SelectedEvidence.Text = row.Evidence;
    }

    private sealed class EventRow
    {
        public string Time { get; init; } = "UNKNOWN";
        public string Severity { get; init; } = "UNKNOWN";
        public string EventType { get; init; } = "UNKNOWN";
        public string Source { get; init; } = "UNKNOWN";
        public string Destination { get; init; } = "UNKNOWN";
        public string EventId { get; init; } = "UNKNOWN";
        public string Description { get; init; } = "UNKNOWN";
        public string Evidence { get; init; } = "UNKNOWN";

        public string Endpoints => $"{Source} → {Destination}";

        public string SearchText =>
            $"{Time} {Severity} {EventType} {Source} {Destination} {EventId} {Description} {Evidence}";

        private static string S(JsonElement element, string key)
        {
            if (!element.TryGetProperty(key, out var value) ||
                value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
                return "UNKNOWN";

            var text = value.ToString();
            return string.IsNullOrWhiteSpace(text) ? "UNKNOWN" : text;
        }

        public static EventRow? From(JsonElement x)
        {
            if (x.ValueKind != JsonValueKind.Object) return null;

            var eventType = S(x, "event_type");
            var description = S(x, "description");
            var evidence = S(x, "evidence");

            if (evidence == "UNKNOWN" &&
                x.TryGetProperty("evidence", out var evidenceValue) &&
                evidenceValue.ValueKind == JsonValueKind.Array)
            {
                evidence = string.Join(
                    "; ",
                    evidenceValue.EnumerateArray().Take(8).Select(v => v.ToString()));
            }

            var timestamp = S(x, "timestamp");
            if (timestamp == "UNKNOWN")
                timestamp = S(x, "created_at");

            return new EventRow
            {
                Time = timestamp,
                Severity = S(x, "severity").ToUpperInvariant(),
                EventType = eventType,
                Source = S(x, "source_ip"),
                Destination = S(x, "destination_ip"),
                EventId = S(x, "event_id"),
                Description = description,
                Evidence = evidence
            };
        }
    }
}
