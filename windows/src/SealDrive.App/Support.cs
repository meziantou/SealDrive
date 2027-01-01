using System.Diagnostics;
using System.Globalization;
using SealDrive.Windows;
using SealDrive.Windows.CloudFiles;

namespace SealDrive.App;

internal static class Shell
{
    public static void OpenFolder(string path) => Process.Start(new ProcessStartInfo("explorer.exe", new List<string> { path }) { UseShellExecute = false })?.Dispose();

    /// <summary>Opens a file with its default app (through the vault's File Explorer folder: decrypted on demand).</summary>
    public static void Open(string path) => Process.Start(new ProcessStartInfo(path) { UseShellExecute = true })?.Dispose();
}

internal static class KeptFiles
{
    /// <summary>What to tell about the decrypted files left in a locked vault's folder: which ones, and what to do.</summary>
    /// <param name="files">The files.</param>
    /// <param name="quitting">The app stops: it can't remove them any more until it runs again.</param>
    public static string Describe(IReadOnlyList<KeptFile> files, bool quitting = false)
    {
        var names = string.Join(", ", files.Take(3).Select(f => Path.GetFileName(f.Path))) + (files.Count > 3 ? $" and {files.Count - 3} more" : "");
        var count = files.Count == 1 ? "1 file is" : $"{files.Count} files are";
        var advice = quitting
            ? "They are removed when SealDrive starts again, or uploaded first when you unlock the vault, if they are not in it yet."
            : files.All(f => f.InVault) ? "Close the applications that use them: they are removed within a minute."
            : files.Any(f => f.InVault) ? "Close the applications that use them. Those not in the vault yet are uploaded when you unlock it."
            : "They are not in the vault yet: unlock it to upload them.";
        return $"{count} still decrypted on this PC ({names}). {advice}";
    }
}

internal static class Format
{
    public static string Size(ulong bytes)
    {
        string[] units = ["bytes", "KB", "MB", "GB", "TB"];
        double v = bytes;
        var u = 0;
        while (v >= 1024 && u < units.Length - 1)
        {
            v /= 1024;
            u++;
        }

        return u == 0 ? $"{bytes} bytes" : v.ToString(v < 10 ? "0.0" : "0", CultureInfo.CurrentCulture) + " " + units[u];
    }

    public static string Date(ulong ms) => ms == 0 ? "" : DateTimeOffset.FromUnixTimeMilliseconds((long)ms).LocalDateTime.ToString("g", CultureInfo.CurrentCulture);
}

/// <summary>
/// A small log of the app's background problems, in <c>%LOCALAPPDATA%\SealDrive\app.log</c>. It stays after a vault is
/// locked or removed: no names or paths of files, whether in a vault or being added to it, and no names of vaults (SEC-08).
/// Use IDs, and never the message of an exception.
/// </summary>
internal static class Diagnostics
{
    private static readonly object Lock = new();

    public static void Log(string what, Exception e) => Log($"{what}: {LogText.Describe(e)}");

    public static void Log(string message)
    {
        try
        {
            lock (Lock)
            {
                var path = Path.Combine(Windows.AppPaths.Default.Root, "app.log");
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                if (File.Exists(path) && new FileInfo(path).Length > 1 << 20)
                {
                    File.Move(path, path + ".old", overwrite: true);
                }

                File.AppendAllText(path, $"{DateTimeOffset.Now:O} {message}{Environment.NewLine}");
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
        }
    }
}
