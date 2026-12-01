using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;

namespace NEXARIS.Desktop.Services;

public sealed class BoolToBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object? parameter, CultureInfo culture)
        => value is bool b && b ? new SolidColorBrush(Color.FromRgb(53, 224, 138)) : new SolidColorBrush(Color.FromRgb(127, 141, 165));

    public object ConvertBack(object value, Type targetType, object? parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class ZeroToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is int i) return i == 0 ? Visibility.Visible : Visibility.Collapsed;
        if (value is long l) return l == 0 ? Visibility.Visible : Visibility.Collapsed;
        return Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object? parameter, CultureInfo culture) => Binding.DoNothing;
}
