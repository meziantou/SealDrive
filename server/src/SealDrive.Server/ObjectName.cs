using System.Diagnostics.CodeAnalysis;

namespace SealDrive.Server;

/// <summary>A validated object name (spec 11 §3): the only way user input reaches a path.</summary>
internal sealed record ObjectName
{
    public const int MaxSegments = 4;

    private ObjectName(string value) => Value = value;

    public string Value { get; }

    public static bool TryParse([NotNullWhen(true)] string? value, [NotNullWhen(true)] out ObjectName? result)
    {
        result = null;
        if (value is null || value.Length > 255)
            return false;

        var segments = value.Split('/');
        if (segments.Length > MaxSegments || segments[0] is "tmp" || !segments.All(IsValidSegment))
            return false;

        result = new ObjectName(value);
        return true;
    }

    public override string ToString() => Value;

    // The first character excludes `.` and `..`.
    private static bool IsValidSegment(string segment)
        => segment.Length is > 0 and <= 64
        && (char.IsAsciiLetterLower(segment[0]) || char.IsAsciiDigit(segment[0]))
        && segment.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c is '.' or '_' or '-');
}
