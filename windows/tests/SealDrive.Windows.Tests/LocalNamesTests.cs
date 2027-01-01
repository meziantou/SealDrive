using SealDrive.Kit;

namespace SealDrive.Windows.Tests;

/// <summary>Same cases as the core's <c>name_tests</c>: the two implementations must agree.</summary>
public sealed class LocalNamesTests
{
    [Theory]
    [InlineData("..", "__")]
    [InlineData(".", "_")]
    [InlineData("", "_")]
    [InlineData(@"..\..\AppData\x.bat", ".._.._AppData_x.bat")]
    [InlineData(@"C:\Windows\x", "C__Windows_x")]
    [InlineData(@"\\host\share", "__host_share")]
    [InlineData("a?b.txt", "a_b.txt")]
    [InlineData("a:b.txt", "a_b.txt")]
    [InlineData("x.bat.", "x.bat_")]
    [InlineData("x. .", "x___")]
    [InlineData("...", "___")]
    [InlineData("tab\t", "tab_")]
    [InlineData("con", "_con")]
    [InlineData("NUL.txt", "_NUL.txt")]
    [InlineData("com1 .log", "_com1 .log")]
    [InlineData("LPT².txt", "_LPT².txt")]
    [InlineData("com10", "com10")]
    [InlineData("console", "console")]
    [InlineData("été.txt", "été.txt")]
    public void Vault_names_become_one_valid_file_name(string vaultName, string expected)
    {
        Assert.Equal(expected, LocalNames.For(vaultName));
        Assert.Equal(expected, LocalNames.For(expected));
        Assert.Equal(Path.Combine(@"C:\vault", expected), LocalNames.Combine(@"C:\vault", expected));
    }

    [Theory]
    [InlineData("..")]
    [InlineData(@"..\x")]
    [InlineData(@"a\b")]
    [InlineData(@"C:\x")]
    [InlineData("x.")]
    [InlineData("")]
    public void Combine_refuses_what_is_not_directly_in_the_folder(string name) =>
        Assert.Throws<IOException>(() => LocalNames.Combine(@"C:\vault", name));

    [Fact]
    public void Items_of_a_folder_never_share_a_local_name()
    {
        static NodeInfo Node(string id, string name, string kind = "file") => new(id, "", kind, name, 0, null, 0, 0, null, default, "active");
        NodeInfo[] nodes = [Node("1", "a?b.txt"), Node("2", "a:b.txt"), Node("3", "a_b.txt"), Node("4", "v1:x", "folder"), Node("5", "v1_x", "folder")];
        var names = LocalNames.Assign(nodes);
        Assert.Equal(["a_b (1).txt", "a_b (2).txt", "a_b.txt", "v1_x (1)", "v1_x"], nodes.Select(n => names[n.Id]));
        Assert.Equal(names, LocalNames.Assign(nodes.Reverse()));

        var stem = new string('界', 83);
        var longNames = LocalNames.Assign([Node("1", stem + "?:.txt"), Node("2", stem + "__.txt")]);
        Assert.Equal(new string('界', 82) + " (1).txt", longNames["1"]);
        Assert.Equal(stem + "__.txt", longNames["2"]);
        Assert.Equal(255, LocalNames.For("CON." + new string('a', 251)).Length);
    }
}
