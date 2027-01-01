using System.ComponentModel;
using SealDrive.Kit;

namespace SealDrive.Windows;

/// <summary>What the log says about an error. The log must not hold names or paths of the user's files (SEC-08).</summary>
public static class LogText
{
    /// <summary>
    /// The type, code and stack of an exception and of those that caused it. Never their messages, which often name a file.
    /// </summary>
    /// <param name="exception">The exception.</param>
    /// <param name="stack">Without it, for the problem of one file that is tried again every few seconds.</param>
    public static string Describe(Exception exception, bool stack = true)
    {
        var code = exception switch
        {
            SealDriveException c => c.Code,
            Win32Exception w => $"0x{w.NativeErrorCode:X8}",
            _ => $"0x{exception.HResult:X8}",
        };
        var text = $"{exception.GetType()} {code}";
        if (stack && exception.StackTrace is { } trace)
        {
            text += Environment.NewLine + trace;
        }

        IEnumerable<Exception> causes = exception is AggregateException a ? a.InnerExceptions
            : exception.InnerException is { } inner ? [inner]
            : [];
        return causes.Aggregate(text, (t, e) => $"{t}{Environment.NewLine}caused by {Describe(e, stack)}");
    }
}
