using System.Globalization;
using System.Runtime.InteropServices;

namespace SealDrive.Server;

/// <summary>What a <c>Range</c> header asks for (RFC 9110 §14).</summary>
[StructLayout(LayoutKind.Auto)]
internal readonly record struct ByteRange(ByteRangeKind Kind, long Start = 0, long End = 0)
{
    /// <summary>Parses a single range (<c>bytes=a-b</c>, <c>bytes=a-</c>, <c>bytes=-n</c>) for an object of <paramref name="length"/> bytes.</summary>
    public static ByteRange Parse(string? header, long length)
    {
        var full = new ByteRange(ByteRangeKind.Full);
        var unsatisfiable = new ByteRange(ByteRangeKind.Unsatisfiable);
        if (header is null || !header.StartsWith("bytes=", StringComparison.Ordinal))
            return full;

        var spec = header.AsSpan("bytes=".Length);
        var separator = spec.IndexOf('-');
        if (separator < 0 || spec.Contains(','))
            return full;

        var first = spec[..separator].Trim();
        var last = spec[(separator + 1)..].Trim();
        if (first.IsEmpty)
        {
            if (!TryParseNumber(last, out var suffix))
                return full;

            return suffix is 0 || length is 0 ? unsatisfiable : new ByteRange(ByteRangeKind.Partial, Math.Max(0, length - suffix), length - 1);
        }

        if (!TryParseNumber(first, out var start))
            return full;

        var end = long.MaxValue;
        if (!last.IsEmpty && (!TryParseNumber(last, out end) || end < start))
            return full;

        return start >= length ? unsatisfiable : new ByteRange(ByteRangeKind.Partial, start, Math.Min(end, length - 1));
    }

    // `NumberStyles.None`: digits only, without a sign or spaces.
    private static bool TryParseNumber(ReadOnlySpan<char> value, out long result) => long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out result);
}
