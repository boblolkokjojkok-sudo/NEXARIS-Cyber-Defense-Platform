using System.Collections.Specialized;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using NEXARIS.Desktop.Models;

namespace NEXARIS.Desktop.Views;

public partial class TrafficChart : UserControl
{
    public static readonly DependencyProperty ItemsSourceProperty = DependencyProperty.Register(
        nameof(ItemsSource), typeof(IEnumerable<TrafficSample>), typeof(TrafficChart),
        new PropertyMetadata(null, OnItemsSourceChanged));

    private INotifyCollectionChanged? _observable;

    public IEnumerable<TrafficSample>? ItemsSource
    {
        get => (IEnumerable<TrafficSample>?)GetValue(ItemsSourceProperty);
        set => SetValue(ItemsSourceProperty, value);
    }

    public TrafficChart()
    {
        InitializeComponent();
        SizeChanged += (_, _) => Redraw();
    }

    private static void OnItemsSourceChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        var chart = (TrafficChart)d;
        if (chart._observable is not null) chart._observable.CollectionChanged -= chart.OnCollectionChanged;
        chart._observable = e.NewValue as INotifyCollectionChanged;
        if (chart._observable is not null) chart._observable.CollectionChanged += chart.OnCollectionChanged;
        chart.Redraw();
    }

    private void OnCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e) => Dispatcher.Invoke(Redraw);

    private void Redraw()
    {
        if (!IsLoaded || ChartCanvas.ActualWidth < 20 || ChartCanvas.ActualHeight < 20) return;
        ChartCanvas.Children.Clear();
        var samples = ItemsSource?.ToList() ?? new List<TrafficSample>();
        if (samples.Count == 0) return;

        var packetMax = Math.Max(1d, samples.Max(x => x.PacketsPerSecond));
        var byteMax = Math.Max(1d, samples.Max(x => x.BytesPerSecond));
        var width = Math.Max(1, ChartCanvas.ActualWidth - 8);
        var height = Math.Max(1, ChartCanvas.ActualHeight - 8);

        DrawGrid(width, height);
        DrawSeries(samples, packetMax, height, "#20B9FF", true);
        DrawSeries(samples, byteMax, height, "#805CFF", false);

        var latest = samples[^1];
        PacketsLabel.Text = FormatRate(latest.PacketsPerSecond, "pps");
        BytesLabel.Text = FormatRate(latest.BytesPerSecond, "B/s");
    }

    private void DrawGrid(double width, double height)
    {
        for (var i = 1; i < 4; i++)
        {
            var y = height * i / 4;
            ChartCanvas.Children.Add(new Line { X1 = 0, X2 = width, Y1 = y, Y2 = y, Stroke = new SolidColorBrush(Color.FromArgb(55, 80, 100, 130)), StrokeThickness = 1 });
        }
    }

    private void DrawSeries(IReadOnlyList<TrafficSample> samples, double max, double height, string color, bool packets)
    {
        var polyline = new Polyline { Stroke = (Brush)new BrushConverter().ConvertFromString(color)!, StrokeThickness = 1.8, SnapsToDevicePixels = true };
        var width = Math.Max(1, ChartCanvas.ActualWidth - 8);
        for (var i = 0; i < samples.Count; i++)
        {
            var x = samples.Count == 1 ? width / 2 : i * width / (samples.Count - 1);
            var value = packets ? samples[i].SmoothedPacketsPerSecond : samples[i].SmoothedBytesPerSecond;
            var y = height - (value / max * (height - 8)) - 4;
            polyline.Points.Add(new Point(x, Math.Max(2, Math.Min(height - 2, y))));
        }
        ChartCanvas.Children.Add(polyline);
    }

    private static string FormatRate(double value, string unit)
    {
        if (value >= 1024 * 1024) return $"{value / (1024 * 1024):N1} M{unit}";
        if (value >= 1024) return $"{value / 1024:N1} K{unit}";
        return $"{value:N0} {unit}";
    }
}
