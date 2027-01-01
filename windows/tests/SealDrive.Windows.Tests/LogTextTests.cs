using System.ComponentModel;
using SealDrive.Kit;

namespace SealDrive.Windows.Tests;

/// <summary>The log must not hold names or paths (SEC-08), and the messages of exceptions often do.</summary>
public sealed class LogTextTests
{
    private const string Secret = @"C:\vault\divorce.docx";

    [Fact]
    public void Exceptions_are_logged_without_their_message()
    {
        Exception e;
        try
        {
            try
            {
                throw new FileNotFoundException($"Could not find '{Secret}'", Secret);
            }
            catch (FileNotFoundException inner)
            {
                throw new AggregateException(Secret, inner, new Win32Exception(5, $"open {Secret}"), new SealDriveException("NameConflict", Secret));
            }
        }
        catch (AggregateException thrown)
        {
            e = thrown;
        }

        var text = LogText.Describe(e);
        Assert.DoesNotContain("divorce", text, StringComparison.Ordinal);
        Assert.DoesNotContain("vault\\", text, StringComparison.Ordinal);
        Assert.Contains("System.IO.FileNotFoundException 0x80070002", text, StringComparison.Ordinal);
        Assert.Contains("System.ComponentModel.Win32Exception 0x00000005", text, StringComparison.Ordinal);
        Assert.Contains("SealDrive.Kit.SealDriveException NameConflict", text, StringComparison.Ordinal);
        Assert.Contains(nameof(Exceptions_are_logged_without_their_message), text, StringComparison.Ordinal);
        Assert.DoesNotContain(nameof(Exceptions_are_logged_without_their_message), LogText.Describe(e, stack: false), StringComparison.Ordinal);
    }
}
