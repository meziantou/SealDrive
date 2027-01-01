using System.Buffers;
using System.Text;
using SealDrive.Kit;

namespace SealDrive.Windows;

/// <summary>
/// The file names that vault items get on this PC. A vault accepts names that Windows doesn't (<c>a?b.txt</c>,
/// <c>CON</c>), and another client chooses them: <c>..\x</c> must never lead outside the folder it is shown in. Every
/// local path of a vault item is built here. Same rules as the core's <c>local_file_name</c>.
/// </summary>
public static class LocalNames
{
    private const int MaxNameBytes = 255;
    private static readonly SearchValues<char> Invalid = SearchValues.Create("<>:\"/\\|?*");
    private static readonly string[] Devices = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];

    /// <summary>A single path component that Windows can create, equal to <paramref name="vaultName"/> when possible.</summary>
    public static string For(string vaultName)
    {
        if (vaultName.Length == 0)
        {
            return "_";
        }

        var chars = vaultName.ToCharArray();
        for (var i = 0; i < chars.Length; i++)
        {
            if (chars[i] < ' ' || Invalid.Contains(chars[i]))
            {
                chars[i] = '_';
            }
        }

        static string ReplaceTrailing(string text) => text.TrimEnd('.', ' ').PadRight(text.Length, '_');

        var name = ReplaceTrailing(Prefix(new string(chars), MaxNameBytes));
        var stem = name.Split('.')[0].TrimEnd();
        var numbered = stem.Length == 4
            && (stem.StartsWith("COM", StringComparison.OrdinalIgnoreCase) || stem.StartsWith("LPT", StringComparison.OrdinalIgnoreCase))
            && (char.IsAsciiDigit(stem[3]) || stem[3] is '¹' or '²' or '³');
        if (numbered || Devices.Contains(stem, StringComparer.OrdinalIgnoreCase))
        {
            // Truncation can expose a trailing dot or space, which Windows would drop.
            name = ReplaceTrailing(Prefix("_" + name, MaxNameBytes));
        }

        return name;
    }

    /// <summary>
    /// The local name of each item of a folder (by node ID). Two items never get the same one: those whose vault name
    /// works as is keep it, the others get a suffix like "a_b (1).txt". The result only depends on the items.
    /// </summary>
    public static Dictionary<string, string> Assign(IEnumerable<NodeInfo> siblings)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (node, name) in siblings
            .Select(n => (Node: n, Name: For(n.Name)))
            .OrderBy(x => x.Name == x.Node.Name ? 0 : 1)
            .ThenBy(x => x.Node.Id, StringComparer.Ordinal))
        {
            var free = name;
            for (var i = 1; !used.Add(free); i++)
            {
                free = WithSuffix(name, i, node.IsFolder);
            }

            result[node.Id] = free;
        }

        return result;
    }

    /// <summary>The path of <paramref name="name"/> in <paramref name="directory"/>; refuses anything that isn't directly in it.</summary>
    public static string Combine(string directory, string name)
    {
        var parent = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));
        var path = Path.GetFullPath(Path.Combine(parent, name));
        if (Path.GetFileName(path) != name || !string.Equals(Path.TrimEndingDirectorySeparator(Path.GetDirectoryName(path) ?? ""), parent, StringComparison.OrdinalIgnoreCase))
        {
            throw new IOException($"\"{name}\" is not a valid file name in {directory}");
        }

        return path;
    }

    /// <summary>Where to save a vault item in <paramref name="directory"/> without replacing an existing file.</summary>
    public static string FreePath(string directory, NodeInfo node)
    {
        var name = For(node.Name);
        var path = Combine(directory, name);
        for (var i = 1; File.Exists(path) || Directory.Exists(path); i++)
        {
            path = Combine(directory, WithSuffix(name, i, node.IsFolder));
        }

        return path;
    }

    internal static string WithSuffix(string name, int i, bool isFolder)
    {
        var suffix = $" ({i})";
        var room = MaxNameBytes - suffix.Length;
        var ext = isFolder || name.LastIndexOf('.') <= 0 ? "" : Path.GetExtension(name);
        var stem = Prefix(name[..^ext.Length], room - Encoding.UTF8.GetByteCount(ext));
        return stem.Length == 0 ? Prefix(name, room) + suffix : stem + suffix + ext;
    }

    private static string Prefix(string name, int maxBytes)
    {
        var length = 0;
        foreach (var rune in name.EnumerateRunes())
        {
            maxBytes -= rune.Utf8SequenceLength;
            if (maxBytes < 0)
            {
                break;
            }

            length += rune.Utf16SequenceLength;
        }

        return name[..length];
    }
}
