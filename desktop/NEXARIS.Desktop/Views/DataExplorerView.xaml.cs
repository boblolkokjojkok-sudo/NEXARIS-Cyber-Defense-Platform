using System.Collections.ObjectModel;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using NEXARIS.Desktop.Models;
using NEXARIS.Desktop.ViewModels;

namespace NEXARIS.Desktop.Views;

public partial class DataExplorerView : UserControl
{
    private readonly MainViewModel _vm;
    private readonly NavigationItem _item;
    private bool _loaded;

    public DataExplorerView(MainViewModel vm, NavigationItem item)
    {
        InitializeComponent();
        _vm = vm;
        _item = item;
        TitleText.Text = item.Title;
        Loaded += async (_, _) => { if (!_loaded) { _loaded = true; await LoadAsync(); } };
    }

    private async void Refresh_Click(object sender, RoutedEventArgs e) => await LoadAsync();

    public async Task LoadAsync()
    {
        StatusText.Text = "Загрузка…";
        var doc = await _vm.GetEndpointAsync(_item.Endpoint);
        if (doc is null)
        {
            DataGrid.ItemsSource = null;
            DataGrid.Columns.Clear();
            StatusText.Text = "API / ДАННЫЕ НЕДОСТУПНЫ";
            return;
        }

        var rows = ExtractRows(doc.RootElement);
        BuildColumns(rows);
        DataGrid.ItemsSource = rows;
        StatusText.Text = rows.Count == 0 ? "NO DATA" : $"OBSERVED · {rows.Count} записей";
    }

    private static ObservableCollection<Dictionary<string, string>> ExtractRows(JsonElement root)
    {
        var result = new ObservableCollection<Dictionary<string, string>>();
        if (root.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in root.EnumerateArray()) result.Add(ToRow(item));
            return result;
        }
        if (root.ValueKind != JsonValueKind.Object) return result;

        // Prefer a top-level collection commonly returned by NEXARIS endpoints.
        foreach (var name in new[] { "items", "events", "alerts", "incidents", "flows", "hosts", "cases", "packets", "reports", "techniques", "evidence_classes" })
        {
            if (root.TryGetProperty(name, out var collection) && collection.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in collection.EnumerateArray()) result.Add(ToRow(item));
                return result;
            }
        }

        result.Add(ToRow(root));
        return result;
    }

    private static Dictionary<string, string> ToRow(JsonElement item)
    {
        var row = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (item.ValueKind != JsonValueKind.Object)
        {
            row["value"] = Format(item);
            return row;
        }
        foreach (var prop in item.EnumerateObject()) row[prop.Name] = Format(prop.Value);
        return row;
    }

    private static string Format(JsonElement value)
    {
        return value.ValueKind switch
        {
            JsonValueKind.String => value.GetString() ?? "",
            JsonValueKind.Number => value.ToString(),
            JsonValueKind.True => "TRUE",
            JsonValueKind.False => "FALSE",
            JsonValueKind.Null => "UNKNOWN",
            JsonValueKind.Array => string.Join(", ", value.EnumerateArray().Take(8).Select(Format)) + (value.GetArrayLength() > 8 ? " …" : ""),
            JsonValueKind.Object => value.GetRawText(),
            _ => value.ToString()
        };
    }

    private void BuildColumns(IReadOnlyCollection<Dictionary<string, string>> rows)
    {
        DataGrid.Columns.Clear();
        var keys = rows.SelectMany(x => x.Keys).Distinct(StringComparer.OrdinalIgnoreCase).Take(18).ToList();
        foreach (var key in keys)
        {
            var binding = new System.Windows.Data.Binding($"[{key}]") { FallbackValue = "UNKNOWN" };
            DataGrid.Columns.Add(new DataGridTextColumn { Header = key.ToUpperInvariant(), Binding = binding, Width = new DataGridLength(1, DataGridLengthUnitType.Auto) });
        }
    }
}
