namespace CyberArk.Migrator.Core.Models;

public record Safe
{
    public string Name { get; init; } = "";
    public string? Description { get; init; }
}

public record Platform
{
    public string Name { get; init; } = "";
    public string Technology { get; init; } = "";
}

public record Account
{
    public string Safe { get; init; } = "";
    public string Platform { get; init; } = "";
    public string Address { get; init; } = "";
    public int Port { get; init; }
    public string Username { get; init; } = "";
    public string Secret { get; init; } = "";
    public bool Rotatable { get; init; }
    public Dictionary<string,string>? Meta { get; init; }
}

public interface ISourceProvider
{
    string Name { get; }
    Task AuthenticateAsync(CancellationToken ct);
    IAsyncEnumerable<Account> ExportAccountsAsync(CancellationToken ct);
}

public interface ITargetProvider
{
    string Name { get; }
    Task AuthenticateAsync(CancellationToken ct);
    Task EnsureSafesAsync(IEnumerable<Safe> safes, CancellationToken ct);
    Task EnsurePlatformsAsync(IEnumerable<Platform> platforms, CancellationToken ct);
    Task ImportAccountsAsync(IEnumerable<Account> accounts, CancellationToken ct);
}

public sealed class AppSettings
{
    public EndpointSettings PCloud { get; set; } = new();
    public EndpointSettings SelfHosted { get; set; } = new();
    public string? MappingFile { get; set; }
    public string? AuditBasePath { get; set; }
}

public sealed class EndpointSettings
{
    public string BaseUrl { get; set; } = "https://example/api";
    public string Username { get; set; } = "user";
    public string Password { get; set; } = "pass";
}