namespace SealDrive.Server;

internal readonly record struct ObjectPage(IReadOnlyList<ObjectEntry> Items, string? NextCursor);
