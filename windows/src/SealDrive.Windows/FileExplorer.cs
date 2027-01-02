using System.Diagnostics;

namespace SealDrive.Windows;

/// <summary>Windows File Explorer.</summary>
public static class FileExplorer
{
    /// <summary>
    /// How to show a folder. With a name only, Windows would first look for the program in the folder of the app and in the
    /// current one.
    /// </summary>
    public static ProcessStartInfo StartInfo(string folder) =>
        new(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), [folder]) { UseShellExecute = false };
}
