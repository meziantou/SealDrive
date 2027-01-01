namespace SealDrive.Server.Tests;

/// <summary>Object names are the only user input that reaches a file path, and byte ranges decide which part of a file is read.</summary>
public sealed class InputValidationTests
{
    [Theory]
    [InlineData("sealdrive.json", true)]
    [InlineData("packs/ab/0f-x_y.pack", true)]
    [InlineData("a/b/c/d", true)]
    [InlineData("a/b/c/d/e", false)]
    [InlineData("tmp", false)]
    [InlineData("tmp/x", false)]
    [InlineData("tmpx", true)]
    [InlineData("logs/tmp", true)]
    [InlineData("", false)]
    [InlineData("/a", false)]
    [InlineData("a/", false)]
    [InlineData("a//b", false)]
    [InlineData("a/../b", false)]
    [InlineData("a/.b", false)]
    [InlineData("A", false)]
    [InlineData("é", false)]
    [InlineData("a\\b", false)]
    [InlineData("a:b", false)]
    [InlineData("a\n", false)]
    public void ValidatesObjectNames(string value, bool expected) => Assert.Equal(expected, ObjectName.TryParse(value, out _));

    [Fact]
    public void LimitsTheLengthOfNames()
    {
        Assert.True(ObjectName.TryParse(new string('a', 64), out _));
        Assert.False(ObjectName.TryParse(new string('a', 65), out _));
        var segment = new string('a', 63);
        Assert.True(ObjectName.TryParse(string.Join('/', segment, segment, segment, segment), out _));
        Assert.False(ObjectName.TryParse(string.Join('/', segment, segment, segment, segment + "a"), out _));
    }

    [Theory]
    [InlineData("bytes=0-0", 10, 0, 0)]
    [InlineData("bytes=2-5", 10, 2, 5)]
    [InlineData("bytes=2-", 10, 2, 9)]
    [InlineData("bytes=2-500", 10, 2, 9)]
    [InlineData("bytes=-3", 10, 7, 9)]
    [InlineData("bytes=-300", 10, 0, 9)]
    public void ParsesRanges(string header, long length, long start, long end)
        => Assert.Equal(new ByteRange(ByteRangeKind.Partial, start, end), ByteRange.Parse(header, length));

    [Theory]
    [InlineData("bytes=10-", 10)]
    [InlineData("bytes=10-20", 10)]
    [InlineData("bytes=-0", 10)]
    [InlineData("bytes=0-", 0)]
    [InlineData("bytes=-1", 0)]
    public void DetectsRangesOutsideTheObject(string header, long length) => Assert.Equal(ByteRangeKind.Unsatisfiable, ByteRange.Parse(header, length).Kind);

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("bytes")]
    [InlineData("bytes=")]
    [InlineData("bytes=-")]
    [InlineData("bytes=5")]
    [InlineData("bytes=5-2")]
    [InlineData("bytes=x-3")]
    [InlineData("bytes=+1-3")]
    [InlineData("bytes=--3")]
    [InlineData("bytes=0-1,3-4")]
    [InlineData("bytes=99999999999999999999-")]
    [InlineData("items=0-1")]
    public void IgnoresInvalidRanges(string? header) => Assert.Equal(ByteRangeKind.Full, ByteRange.Parse(header, 10).Kind);

    /// <summary>Random inputs made of the characters that matter.</summary>
    [Fact]
    public void AcceptedInputsAreAlwaysSafe()
    {
        var random = new Random(20261230);
        var (names, ranges) = (0, 0);
        for (var i = 0; i < 500_000; i++)
        {
            var name = new string(random.GetItems("abtmp019._-/\\:%A \0é".AsSpan(), random.Next(1, 12)));
            if (ObjectName.TryParse(name, out var parsed))
            {
                names++;
                Assert.Equal(name, parsed.Value);
                var segments = name.Split('/');
                Assert.InRange(segments.Length, 1, ObjectName.MaxSegments);
                Assert.NotEqual("tmp", segments[0]);
                Assert.All(segments, segment => Assert.False(segment is "" || segment[0] is '.'));
                Assert.DoesNotContain(name, c => !char.IsAsciiLetterLower(c) && !char.IsAsciiDigit(c) && c is not ('.' or '_' or '-' or '/'));
            }

            var length = random.Next(0, 20);
            var range = ByteRange.Parse("bytes=" + new string(random.GetItems("0123456789--, x".AsSpan(), random.Next(1, 7))), length);
            if (range.Kind is ByteRangeKind.Partial)
            {
                ranges++;
                Assert.True(range.Start >= 0 && range.Start <= range.End && range.End < length, $"{range} of {length}");
            }
        }

        Assert.True(names > 1000 && ranges > 1000, $"{names} names, {ranges} ranges");
    }
}
