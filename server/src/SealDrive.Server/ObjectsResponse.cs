namespace SealDrive.Server;

internal sealed record ObjectsResponse(IReadOnlyList<ObjectEntry> Items, string? NextCursor);
