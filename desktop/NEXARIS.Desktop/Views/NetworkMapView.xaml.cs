using System.Collections.ObjectModel;
using System.Net;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shapes;
using NEXARIS.Desktop.Models;
using NEXARIS.Desktop.ViewModels;

namespace NEXARIS.Desktop.Views;

public partial class NetworkMapView : UserControl
{
    private readonly MainViewModel _vm;
    private readonly ObservableCollection<NetworkFlowEdge> _flows = new();
    private string _localIp = "UNKNOWN";
    private readonly Dictionary<string, Point> _positions = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<Line, NetworkFlowEdge> _lineFlows = new();
    private readonly Dictionary<FrameworkElement, string> _nodeIps = new();

    public NetworkMapView(MainViewModel vm)
    {
        InitializeComponent();
        _vm = vm;
        FlowList.ItemsSource = _flows;
        Loaded += async (_, _) => await LoadAsync();
    }

    public async Task LoadAsync()
    {
        StatusText.Text = "Загрузка потоков…";
        var dashboard = await _vm.GetEndpointAsync("/api/v1/dashboard");
        if (dashboard?.RootElement.ValueKind == JsonValueKind.Object && dashboard.RootElement.TryGetProperty("local_ip", out var local))
            _localIp = local.GetString() ?? "UNKNOWN";
        else
            _localIp = "UNKNOWN";

        LocalHostText.Text = $"LOCAL · {_localIp}";
        var doc = await _vm.GetEndpointAsync("/api/v1/flows");
        _flows.Clear();
        if (doc is null)
        {
            StatusText.Text = "API / ДАННЫЕ НЕДОСТУПНЫ";
            RenderMap();
            return;
        }

        var root = doc.RootElement;
        IEnumerable<JsonElement> items = root.ValueKind == JsonValueKind.Array
            ? root.EnumerateArray()
            : root.ValueKind == JsonValueKind.Object && root.TryGetProperty("flows", out var flows) && flows.ValueKind == JsonValueKind.Array
                ? flows.EnumerateArray()
                : Enumerable.Empty<JsonElement>();

        foreach (var item in items.Select(ToFlow).Where(x => x is not null).Cast<NetworkFlowEdge>()
                     .OrderByDescending(x => x.Bytes).Take(80))
            _flows.Add(item);

        StatusText.Text = _flows.Count == 0 ? "NO DATA · потоки пока не наблюдаются" : $"OBSERVED · {_flows.Count} потоков · обновляется вместе с сенсором";
        RenderMap();
    }

    private static NetworkFlowEdge? ToFlow(JsonElement item)
    {
        if (item.ValueKind != JsonValueKind.Object) return null;
        string Get(string name) => item.TryGetProperty(name, out var value) ? value.ToString() : "UNKNOWN";
        long GetLong(string name)
        {
            if (!item.TryGetProperty(name, out var value)) return 0;
            return value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var n) ? n : long.TryParse(value.ToString(), out var parsed) ? parsed : 0;
        }
        var src = Get("src_ip");
        var dst = Get("dst_ip");
        if (string.IsNullOrWhiteSpace(src) || string.IsNullOrWhiteSpace(dst)) return null;
        return new NetworkFlowEdge(src, dst, Get("protocol"), Get("state"), Get("application"), GetLong("packets"), GetLong("bytes"));
    }

    private void RenderMap()
    {
        MapCanvas.Children.Clear();
        _positions.Clear();
        _lineFlows.Clear();
        _nodeIps.Clear();

        DrawGrid();
        if (_flows.Count == 0)
        {
            DrawCenterMessage("Нет наблюдаемых потоков");
            return;
        }

        var width = Math.Max(500, MapCanvas.ActualWidth);
        var height = Math.Max(420, MapCanvas.ActualHeight);
        var local = string.IsNullOrWhiteSpace(_localIp) || _localIp == "UNKNOWN" ? _flows.First().Source : _localIp;
        var remoteIps = _flows
            .SelectMany(x => new[] { x.Source, x.Destination })
            .Where(x => !x.Equals(local, StringComparison.OrdinalIgnoreCase) && x != "UNKNOWN")
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(28)
            .ToList();

        var center = new Point(width / 2, height / 2);
        _positions[local] = center;
        var radiusX = Math.Max(190, width * 0.34);
        var radiusY = Math.Max(150, height * 0.34);
        for (var i = 0; i < remoteIps.Count; i++)
        {
            var angle = (-Math.PI / 2) + (2 * Math.PI * i / Math.Max(1, remoteIps.Count));
            _positions[remoteIps[i]] = new Point(
                center.X + radiusX * Math.Cos(angle),
                center.Y + radiusY * Math.Sin(angle));
        }

        foreach (var flow in _flows)
        {
            if (!_positions.ContainsKey(flow.Source)) _positions[flow.Source] = FallbackPosition(flow.Source, width, height);
            if (!_positions.ContainsKey(flow.Destination)) _positions[flow.Destination] = FallbackPosition(flow.Destination, width, height);
            DrawEdge(flow, _positions[flow.Source], _positions[flow.Destination]);
        }

        foreach (var pair in _positions)
            DrawNode(pair.Key, pair.Value, pair.Key.Equals(local, StringComparison.OrdinalIgnoreCase));
    }

    private Point FallbackPosition(string ip, double width, double height)
    {
        var hash = Math.Abs(StringComparer.OrdinalIgnoreCase.GetHashCode(ip));
        var x = 80 + (hash % Math.Max(1, (int)width - 160));
        var y = 90 + ((hash / 997) % Math.Max(1, (int)height - 180));
        return new Point(Math.Clamp(x, 55, width - 55), Math.Clamp(y, 65, height - 65));
    }

    private void DrawGrid()
    {
        var width = Math.Max(500, MapCanvas.ActualWidth);
        var height = Math.Max(420, MapCanvas.ActualHeight);
        for (var x = 0d; x <= width; x += 42)
            MapCanvas.Children.Add(new Line { X1 = x, X2 = x, Y1 = 0, Y2 = height, Stroke = new SolidColorBrush(Color.FromArgb(22, 90, 130, 165)), StrokeThickness = 1 });
        for (var y = 0d; y <= height; y += 42)
            MapCanvas.Children.Add(new Line { X1 = 0, X2 = width, Y1 = y, Y2 = y, Stroke = new SolidColorBrush(Color.FromArgb(22, 90, 130, 165)), StrokeThickness = 1 });
    }

    private void DrawEdge(NetworkFlowEdge flow, Point a, Point b)
    {
        var line = new Line
        {
            X1 = a.X, Y1 = a.Y, X2 = b.X, Y2 = b.Y,
            Stroke = IsExternal(flow.Source) || IsExternal(flow.Destination) ? new SolidColorBrush(Color.FromRgb(160, 92, 220)) : new SolidColorBrush(Color.FromRgb(86, 124, 176)),
            StrokeThickness = Math.Clamp(1 + Math.Log10(Math.Max(1, flow.Bytes)) * 0.55, 1, 4),
            Opacity = 0.72,
            Cursor = Cursors.Hand,
            ToolTip = $"{flow.Endpoint}\n{flow.Protocol} · {flow.FormattedBytes} · {flow.Packets:N0} packets"
        };
        line.MouseDown += (_, _) => SelectFlow(flow);
        MapCanvas.Children.Add(line);
        _lineFlows[line] = flow;
        DrawArrow(a, b, line.Stroke);
    }

    private void DrawArrow(Point a, Point b, Brush brush)
    {
        var dx = b.X - a.X;
        var dy = b.Y - a.Y;
        var length = Math.Sqrt(dx * dx + dy * dy);
        if (length < 30) return;
        var ux = dx / length;
        var uy = dy / length;
        var tip = new Point(b.X - ux * 22, b.Y - uy * 22);
        var left = new Point(tip.X - ux * 9 - uy * 5, tip.Y - uy * 9 + ux * 5);
        var right = new Point(tip.X - ux * 9 + uy * 5, tip.Y - uy * 9 - ux * 5);
        var polygon = new Polygon { Points = new PointCollection { tip, left, right }, Fill = brush, Opacity = 0.8, IsHitTestVisible = false };
        MapCanvas.Children.Add(polygon);
    }

    private void DrawNode(string ip, Point center, bool local)
    {
        var size = local ? 54 : 42;
        var ellipse = new Ellipse
        {
            Width = size,
            Height = size,
            Fill = local ? new SolidColorBrush(Color.FromArgb(235, 19, 65, 91)) : new SolidColorBrush(IsExternal(ip) ? Color.FromArgb(220, 55, 25, 77) : Color.FromArgb(220, 47, 40, 78)),
            Stroke = local ? new SolidColorBrush(Color.FromRgb(53, 224, 138)) : new SolidColorBrush(IsExternal(ip) ? Color.FromRgb(214, 107, 255) : Color.FromRgb(139, 124, 255)),
            StrokeThickness = 1.5,
            Cursor = Cursors.Hand,
            ToolTip = ip
        };
        ellipse.MouseDown += (_, _) => SelectNode(ip);
        Canvas.SetLeft(ellipse, center.X - size / 2);
        Canvas.SetTop(ellipse, center.Y - size / 2);
        MapCanvas.Children.Add(ellipse);
        _nodeIps[ellipse] = ip;

        var label = new TextBlock
        {
            Text = ip,
            Foreground = new SolidColorBrush(Color.FromRgb(220, 229, 242)),
            FontSize = local ? 11 : 9,
            FontWeight = local ? FontWeights.SemiBold : FontWeights.Normal,
            MaxWidth = 170,
            TextAlignment = TextAlignment.Center,
            IsHitTestVisible = false
        };
        Canvas.SetLeft(label, center.X - 85);
        Canvas.SetTop(label, center.Y + size / 2 + 5);
        MapCanvas.Children.Add(label);
    }

    private void SelectFlow(NetworkFlowEdge flow)
    {
        SelectedFlowText.Text = flow.Endpoint;
        SelectedMetaText.Text = $"{flow.Protocol} · {flow.State} · {flow.Application}\n{flow.Packets:N0} packets · {flow.FormattedBytes}";
    }

    private void SelectNode(string ip)
    {
        var related = _flows.Where(x => x.Source.Equals(ip, StringComparison.OrdinalIgnoreCase) || x.Destination.Equals(ip, StringComparison.OrdinalIgnoreCase)).ToList();
        SelectedFlowText.Text = ip;
        SelectedMetaText.Text = related.Count == 0 ? "Нет связанных потоков" : $"{related.Count} наблюдаемых потоков\n{related.Sum(x => x.Packets):N0} packets · {FormatBytes(related.Sum(x => x.Bytes))}";
    }

    private static string FormatBytes(long bytes) => bytes switch
    {
        < 1024 => $"{bytes:N0} B",
        < 1024L * 1024 => $"{bytes / 1024d:N1} KB",
        < 1024L * 1024 * 1024 => $"{bytes / (1024d * 1024d):N1} MB",
        _ => $"{bytes / (1024d * 1024d * 1024d):N2} GB"
    };

    private static bool IsExternal(string ip)
    {
        if (!IPAddress.TryParse(ip, out var address)) return false;
        if (IPAddress.IsLoopback(address)) return false;
        var bytes = address.GetAddressBytes();
        if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            return bytes[0] switch
            {
                10 => false,
                172 when bytes[1] >= 16 && bytes[1] <= 31 => false,
                192 when bytes[1] == 168 => false,
                169 when bytes[1] == 254 => false,
                _ => true
            };
        return !address.IsIPv6LinkLocal && !address.IsIPv6SiteLocal && !(bytes.Length > 0 && (bytes[0] & 0xFE) == 0xFC);
    }

    private void DrawCenterMessage(string message)
    {
        var text = new TextBlock { Text = message, Foreground = new SolidColorBrush(Color.FromRgb(135, 151, 175)), FontSize = 12 };
        text.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
        Canvas.SetLeft(text, Math.Max(20, (MapCanvas.ActualWidth - text.DesiredSize.Width) / 2));
        Canvas.SetTop(text, Math.Max(20, (MapCanvas.ActualHeight - text.DesiredSize.Height) / 2));
        MapCanvas.Children.Add(text);
    }

    private void MapCanvas_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        if (IsLoaded) RenderMap();
    }

    private void MapCanvas_MouseDown(object sender, MouseButtonEventArgs e)
    {
        if (e.OriginalSource == MapCanvas)
        {
            SelectedFlowText.Text = "Нет выбора";
            SelectedMetaText.Text = "Выберите линию или узел на карте";
        }
    }

    private void FlowList_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: NetworkFlowEdge flow })
            SelectFlow(flow);
    }
}
