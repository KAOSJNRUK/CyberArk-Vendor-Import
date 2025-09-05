using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using CyberArk.Migrator.Core.Models;
using CyberArk.Migrator.Infra;

namespace CyberArk.Migrator.Targets;

public abstract class BaseTarget : ITargetProvider
{
    public abstract string Name { get; }
    protected readonly IServiceProvider _sp;
    protected readonly AuditWriter _audit;
    protected CyberArkClient? _client;

    protected BaseTarget(IServiceProvider sp, AuditWriter audit)
    {
        _sp = sp;
        _audit = audit;
    }

    public virtual async Task AuthenticateAsync(CancellationToken ct)
    {
        var http = _sp.GetRequiredService<IHttpClientFactory>().CreateClient("cyberark");
        var cfg = _sp.GetRequiredService<AppSettings>();
        _client = new CyberArkClient(http, GetBaseUrl(cfg));
        await _client.AuthenticateAsync(GetUsername(cfg), GetPassword(cfg), ct);
        _audit.Write(new(DateTimeOffset.UtcNow, "auth", Name, "ok"));
    }

    public virtual async Task EnsureSafesAsync(IEnumerable<Safe> safes, CancellationToken ct)
    {
        foreach (var s in safes.DistinctBy(x => x.Name))
        {
            try
            {
                await _client!.EnsureSafeAsync(s, ct);
                _audit.Write(new(DateTimeOffset.UtcNow, "ensure-safe", s.Name, "ok"));
            }
            catch (Exception ex)
            {
                _audit.Write(new(DateTimeOffset.UtcNow, "ensure-safe", s.Name, "error", ex.Message));
                throw;
            }
        }
    }

    public virtual async Task EnsurePlatformsAsync(IEnumerable<Platform> platforms, CancellationToken ct)
    {
        foreach (var p in platforms.DistinctBy(x => x.Name))
    {
            try
            {
                await _client!.EnsurePlatformAsync(p, ct);
                _audit.Write(new(DateTimeOffset.UtcNow, "ensure-platform", p.Name, "ok"));
            }
            catch (Exception ex)
            {
                _audit.Write(new(DateTimeOffset.UtcNow, "ensure-platform", p.Name, "error", ex.Message));
                throw;
            }
        }
    }

    public virtual async Task ImportAccountsAsync(IEnumerable<Account> accounts, CancellationToken ct)
    {
        foreach (var a in accounts)
        {
            try
            {
                await _client!.ImportAccountAsync(a, ct);
                _audit.Write(new(DateTimeOffset.UtcNow, "import-account", $"{a.Safe}/{a.Username}@{a.Address}", "ok"));
            }
            catch (Exception ex)
            {
                _audit.Write(new(DateTimeOffset.UtcNow, "import-account", $"{a.Safe}/{a.Username}@{a.Address}", "error", ex.Message));
            }
        }
    }

    protected abstract string GetBaseUrl(AppSettings s);
    protected abstract string GetUsername(AppSettings s);
    protected abstract string GetPassword(AppSettings s);
}

public sealed class PCloudTarget : BaseTarget
{
    public override string Name => "PCloud";
    public PCloudTarget(IServiceProvider sp, AuditWriter audit) : base(sp, audit) { }
    protected override string GetBaseUrl(AppSettings s) => s.PCloud.BaseUrl;
    protected override string GetUsername(AppSettings s) => s.PCloud.Username;
    protected override string GetPassword(AppSettings s) => s.PCloud.Password;
}

public sealed class SelfHostedTarget : BaseTarget
{
    public override string Name => "SelfHosted";
    public SelfHostedTarget(IServiceProvider sp, AuditWriter audit) : base(sp, audit) { }
    protected override string GetBaseUrl(AppSettings s) => s.SelfHosted.BaseUrl;
    protected override string GetUsername(AppSettings s) => s.SelfHosted.Username;
    protected override string GetPassword(AppSettings s) => s.SelfHosted.Password;
}