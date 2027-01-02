using SealDrive.Windows;

namespace SealDrive.Windows.Tests;

public sealed class FileExplorerTests
{
    [Fact]
    public void The_one_of_Windows_is_started()
    {
        var start = FileExplorer.StartInfo(@"C:\Users\me\My vault");

        Assert.Equal(Path.Combine(Environment.GetEnvironmentVariable("SystemRoot")!, "explorer.exe"), start.FileName, ignoreCase: true);
        Assert.True(Path.IsPathFullyQualified(start.FileName));
        Assert.True(File.Exists(start.FileName));
        Assert.False(start.UseShellExecute);
        // One argument, whatever spaces it has.
        Assert.Equal([@"C:\Users\me\My vault"], start.ArgumentList);
    }
}
