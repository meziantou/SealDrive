namespace SealDrive.Windows;

/// <summary>Brings a list on the screen up to date in place, so that it keeps its selection and scroll position.</summary>
public static class ListUpdate
{
    /// <summary>Changes only what differs between <paramref name="shown"/> and <paramref name="wanted"/>.</summary>
    /// <param name="shown">The list on the screen.</param>
    /// <param name="wanted">What it must become.</param>
    /// <param name="key">What an item shows; unique in a list. Items with the same key are not replaced.</param>
    /// <param name="maxChanges">The screen is updated after each change: above this number, showing a new list is faster.</param>
    /// <returns>False if there are more changes; nothing was changed then.</returns>
    public static bool TryApply<T, TKey>(IList<T> shown, IReadOnlyList<T> wanted, Func<T, TKey> key, int maxChanges)
    {
        var before = shown.Select(key).ToHashSet();
        var after = wanted.Select(key).ToHashSet();
        if (before.Count(k => !after.Contains(k)) + after.Count(k => !before.Contains(k)) > maxChanges)
        {
            return false;
        }

        for (var i = shown.Count - 1; i >= 0; i--)
        {
            if (!after.Contains(key(shown[i])))
            {
                shown.RemoveAt(i);
            }
        }

        for (var i = 0; i < wanted.Count; i++)
        {
            var k = key(wanted[i]);
            if (i < shown.Count && Same(key(shown[i]), k))
            {
                continue;
            }

            var item = wanted[i];
            if (before.Contains(k))
            {
                // It changed places.
                for (var j = i + 1; j < shown.Count; j++)
                {
                    if (Same(key(shown[j]), k))
                    {
                        item = shown[j];
                        shown.RemoveAt(j);
                        break;
                    }
                }
            }

            shown.Insert(i, item);
        }

        return true;

        static bool Same(TKey a, TKey b) => EqualityComparer<TKey>.Default.Equals(a, b);
    }
}
