using System.Collections.ObjectModel;

namespace SealDrive.Windows.Tests;

public sealed class ListUpdateTests
{
    [Theory]
    [InlineData("a b c", "a b c", 0)]
    [InlineData("a b c", "a c", 1)]
    [InlineData("a c", "a b c", 1)]
    [InlineData("a b c", "a b2 c", 2)]
    [InlineData("", "a b", 2)]
    [InlineData("a b", "", 2)]
    [InlineData("a b c", "c a b", 2)]
    public void Only_what_differs_is_changed(string before, string after, int changes)
    {
        var shown = new ObservableCollection<Row>(Rows(before));
        var kept = shown.ToList();
        var count = 0;
        shown.CollectionChanged += (_, _) => count++;

        Assert.True(ListUpdate.TryApply(shown, Rows(after), r => r.Text, maxChanges: 2));

        Assert.Equal(Rows(after).Select(r => r.Text), shown.Select(r => r.Text));
        Assert.Equal(changes, count);
        // The rows on the screen stay the same objects: they stay selected.
        Assert.All(shown.Where(r => kept.Exists(k => k.Text == r.Text)), r => Assert.Contains(r, kept));
    }

    [Fact]
    public void A_list_with_too_many_changes_is_left_as_it_is()
    {
        var shown = Rows("a b c");
        Assert.False(ListUpdate.TryApply(shown, Rows("a d e"), r => r.Text, maxChanges: 3));
        Assert.Equal(["a", "b", "c"], shown.Select(r => r.Text));
    }

    private static List<Row> Rows(string text) => [.. text.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(t => new Row(t))];

    private sealed class Row(string text)
    {
        public string Text { get; } = text;
    }
}
