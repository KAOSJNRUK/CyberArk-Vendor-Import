using System.Text.Json;
using System.Text.RegularExpressions;
using CyberArk.Migrator.Core.Models;

namespace CyberArk.Migrator.Agent;

public interface IMappingAgent
{
    string Vendor { get; }
    Task<MappingPlan> BuildPlanAsync(IEnumerable<IDictionary<string, object?>> rows, CancellationToken ct);
    Task<IReadOnlyList<Account>> ExecuteAsync(IEnumerable<IDictionary<string, object?>> rows, MappingPlan plan, CancellationToken ct);
}

public sealed record MappingPlan(string Vendor, string Version, IReadOnlyList<FieldMapping> AccountMappings, IReadOnlyDictionary<string,string>? Dictionaries);
public sealed record FieldMapping(string To, string From, Transform? Transform, bool Sensitive=false);
public sealed record Transform(string Fn, string? Arg=null, string? Default=null, string? Pattern=null, string? Replacement=null);

public sealed class MappingAgent : IMappingAgent
{
    public string Vendor { get; }
    private readonly MappingRuleSet _rules;

    public MappingAgent(string vendor, string ruleJson)
    {
        Vendor = vendor;
        _rules = JsonSerializer.Deserialize<MappingRuleSet>(
                     ruleJson,
                     new JsonSerializerOptions { PropertyNameCaseInsensitive = true }
                 ) ?? throw new InvalidOperationException("Invalid mapping rules");
    }

    public Task<MappingPlan> BuildPlanAsync(IEnumerable<IDictionary<string, object?>> rows, CancellationToken ct)
        => Task.FromResult(new MappingPlan(_rules.Vendor, _rules.Version, _rules.Entities.Account.Mappings, _rules.Dictionaries));

    public Task<IReadOnlyList<Account>> ExecuteAsync(IEnumerable<IDictionary<string, object?>> rows, MappingPlan plan, CancellationToken ct)
    {
        var list = new List<Account>();
        foreach (var row in rows)
        {
            ct.ThrowIfCancellationRequested();

            string S(string to) => Apply(Find(plan.AccountMappings, to), row);
            int I(string to, int d = 0) => int.TryParse(S(to), out var n) ? n : d;
            bool B(string to, bool d = true)
            {
                var s = S(to).ToLowerInvariant();
                return s is "1" or "y" or "yes" or "true"
                    ? true
                    : s is "0" or "n" or "no" or "false"
                        ? false
                        : d;
            }

            list.Add(new Account
            {
                Safe      = S("Safe"),
                Platform  = S("Platform"),
                Address   = S("Address"),
                Port      = I("Port", 22),
                Username  = S("Username"),
                Secret    = S("Secret"),
                Rotatable = B("Rotatable", true),
                Meta      = null
            });
        }
        return Task.FromResult<IReadOnlyList<Account>>(list);
    }

    private static FieldMapping? Find(IReadOnlyList<FieldMapping> m, string to) =>
        m.FirstOrDefault(x => string.Equals(x.To, to, StringComparison.OrdinalIgnoreCase));

    private static object? Extract(IDictionary<string, object?> row, string from)
    {
        if (from.Contains('.'))
        {
            object? cur = row;
            foreach (var part in from.Split('.'))
            {
                if (cur is IDictionary<string, object?> d && d.TryGetValue(part, out var nxt)) cur = nxt;
                else return null;
            }
            return cur;
        }
        return row.TryGetValue(from, out var v) ? v : null;
    }

    private static string Apply(FieldMapping? m, IDictionary<string, object?> row)
    {
        if (m is null) return string.Empty;
        var s = (Extract(row, m.From)?.ToString() ?? string.Empty);
        var t = m.Transform;
        if (t is null) return s;

        switch ((t.Fn ?? string.Empty).ToLowerInvariant())
        {
            case "trim":            s = s.Trim(); break;
            case "lower":           s = s.ToLowerInvariant(); break;
            case "upper":           s = s.ToUpperInvariant(); break;
            case "defaultifempty":  if (string.IsNullOrWhiteSpace(s)) s = t.Default ?? string.Empty; break;
            case "regexreplace":    if (!string.IsNullOrEmpty(t.Pattern)) s = Regex.Replace(s, t.Pattern, t.Replacement ?? string.Empty); break;
            case "const":           s = t.Arg ?? string.Empty; break;
        }
        return s;
    }
}

public sealed class MappingRuleSet
{
    public string Vendor { get; set; } = "";
    public string Version { get; set; } = "1.0";
    public Dictionary<string,string>? Dictionaries { get; set; }
    public Entities Entities { get; set; } = new();
}
public sealed class Entities
{
    public AccountEntity Account { get; set; } = new();
}
public sealed class AccountEntity
{
    public string Source { get; set; } = "";
    public List<FieldMapping> Mappings { get; set; } = new();
}