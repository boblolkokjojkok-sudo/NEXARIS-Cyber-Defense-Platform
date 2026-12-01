using System.IO;
using System.Collections.ObjectModel;

namespace NEXARIS.Desktop.Services;

public sealed record CleanerCandidate(string RelativePath, long Bytes, string Category, bool IsDirectory)
{
    public string SizeText => Bytes switch
    {
        < 1024 => $"{Bytes:N0} B",
        < 1024L * 1024 => $"{Bytes / 1024d:N1} KB",
        < 1024L * 1024 * 1024 => $"{Bytes / (1024d * 1024d):N1} MB",
        _ => $"{Bytes / (1024d * 1024d * 1024d):N2} GB"
    };
}

public sealed class ProjectCleanerService
{
    private static readonly HashSet<string> SafeDirs = new(StringComparer.OrdinalIgnoreCase)
    {
        "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".hypothesis", ".tox"
    };

    private static readonly HashSet<string> DeepDirs = new(StringComparer.OrdinalIgnoreCase)
    {
        ".venv", "venv", "build", "dist"
    };

    private static readonly HashSet<string> SafeFiles = new(StringComparer.OrdinalIgnoreCase)
    {
        ".coverage", "coverage.xml"
    };

    private static readonly HashSet<string> ProtectedDirs = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git", "tests", "rules"
    };

    private static readonly HashSet<string> ProtectedFileNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "network_analyzer.db", "network_analyzer_audit.jsonl", "cleanup_manifest.json"
    };

    private static readonly HashSet<string> ProtectedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pcap", ".pcapng", ".cap"
    };

    public string FindProjectRoot()
    {
        var starts = new[] { Directory.GetCurrentDirectory(), AppContext.BaseDirectory }
            .Where(Directory.Exists)
            .Select(Path.GetFullPath);

        foreach (var start in starts)
        {
            var current = new DirectoryInfo(start);
            while (current is not null)
            {
                if (File.Exists(Path.Combine(current.FullName, "tools", "project_cleaner.py")) &&
                    Directory.Exists(Path.Combine(current.FullName, "desktop")))
                    return current.FullName;
                current = current.Parent;
            }
        }

        return Directory.GetCurrentDirectory();
    }

    public Task<IReadOnlyList<CleanerCandidate>> ScanAsync(string root, bool deep, CancellationToken ct = default)
        => Task.Run(() => Scan(root, deep, ct), ct);

    public Task<int> DeleteAsync(string root, IReadOnlyList<CleanerCandidate> candidates, CancellationToken ct = default)
        => Task.Run(() => Delete(root, candidates, ct), ct);

    private static IReadOnlyList<CleanerCandidate> Scan(string root, bool deep, CancellationToken ct)
    {
        var result = new List<CleanerCandidate>();
        var rootPath = Path.GetFullPath(root);
        var candidateDirs = new HashSet<string>(SafeDirs, StringComparer.OrdinalIgnoreCase);
        if (deep) foreach (var dir in DeepDirs) candidateDirs.Add(dir);

        foreach (var path in Directory.EnumerateFileSystemEntries(rootPath, "*", SearchOption.AllDirectories))
        {
            ct.ThrowIfCancellationRequested();
            if (IsProtectedPath(rootPath, path)) continue;

            var info = new FileInfo(path);
            if ((info.Attributes & FileAttributes.ReparsePoint) != 0) continue;

            if (Directory.Exists(path))
            {
                if (candidateDirs.Contains(Path.GetFileName(path)))
                {
                    result.Add(new CleanerCandidate(Relative(rootPath, path), SafeDirectorySize(path), CategoryFor(path), true));
                }
                continue;
            }

            var name = Path.GetFileName(path);
            var ext = Path.GetExtension(path);
            if (SafeFiles.Contains(name) || ext.Equals(".pyc", StringComparison.OrdinalIgnoreCase) || ext.Equals(".pyo", StringComparison.OrdinalIgnoreCase))
            {
                result.Add(new CleanerCandidate(Relative(rootPath, path), SafeFileSize(path), "Python cache", false));
            }
        }

        // Parent directories are enough; don't list their children separately.
        return result
            .OrderBy(x => x.IsDirectory ? 0 : 1)
            .ThenBy(x => x.RelativePath, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static int Delete(string root, IReadOnlyList<CleanerCandidate> candidates, CancellationToken ct)
    {
        var removed = 0;
        foreach (var candidate in candidates)
        {
            ct.ThrowIfCancellationRequested();
            var full = Path.GetFullPath(Path.Combine(root, candidate.RelativePath));
            if (!IsInsideRoot(root, full) || IsProtectedPath(root, full)) continue;
            try
            {
                if (Directory.Exists(full)) Directory.Delete(full, recursive: true);
                else if (File.Exists(full)) File.Delete(full);
                else continue;
                removed++;
            }
            catch
            {
                // A locked/generated file should not abort the whole cleanup.
            }
        }
        return removed;
    }

    private static bool IsProtectedPath(string root, string path)
    {
        if (!IsInsideRoot(root, path)) return true;
        var relative = Relative(root, path);
        var parts = relative.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (parts.Any(p => ProtectedDirs.Contains(p))) return true;
        var name = Path.GetFileName(path);
        if (ProtectedFileNames.Contains(name)) return true;
        if (ProtectedExtensions.Contains(Path.GetExtension(path))) return true;
        return false;
    }

    private static bool IsInsideRoot(string root, string path)
    {
        var fullRoot = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var fullPath = Path.GetFullPath(path);
        return fullPath.StartsWith(fullRoot, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(fullPath, fullRoot.TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase);
    }

    private static string Relative(string root, string path) => Path.GetRelativePath(root, path);

    private static string CategoryFor(string path)
    {
        var name = Path.GetFileName(path);
        if (DeepDirs.Contains(name)) return "Deep / environment";
        return "Python cache";
    }

    private static long SafeFileSize(string path)
    {
        try { return new FileInfo(path).Length; } catch { return 0; }
    }

    private static long SafeDirectorySize(string path)
    {
        long total = 0;
        try
        {
            foreach (var file in Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories))
            {
                try { total += new FileInfo(file).Length; } catch { }
            }
        }
        catch { }
        return total;
    }
}
