namespace SealDrive.Server;

/// <summary>
/// The configuration as written by the administrator (spec 11 §6). <see cref="ServerConfig"/> has the validated values.
/// Collections have no default value here: the binder would add the configured items to it.
/// </summary>
internal sealed class ServerSettings
{
    public string? Listen { get; set; }
    public IReadOnlyList<string>? HostNames { get; set; }
    public IReadOnlyList<string>? Folders { get; set; }
    public string? WebDir { get; set; }
}
