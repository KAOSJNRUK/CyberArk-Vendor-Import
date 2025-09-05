using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace CyberArk.Migrator.Core.Validation;

public enum TenantMode { CPM, SRS }

public static class CsvSchema
{
    public static readonly string[] RequiredCpm = new[]
    {
        "safe","platform","address","port","username","secret_enc","rotatable"
    };

    public static readonly string[] RequiredSrs = new[]
    {
        "safe","platform","address","port","username","secret_enc","rotatable","networkId"
    };

    public static (bool ok, string[] headers, string message, TenantMode mode) Inspect(byte[] csv, bool forceSrs)
    {
        using var sr = new StreamReader(new MemoryStream(csv), Encoding.UTF8, detectEncodingFromByteOrderMarks:true);
        var header = (sr.ReadLine() ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(header))
            return (false, Array.Empty<string>(), "CSV appears empty or has no header row.", TenantMode.CPM);

        var cols = header.Split(',').Select(h => h.Trim().Trim('"')).ToArray();
        var lower = cols.Select(c => c.ToLowerInvariant()).ToArray();
        var isSrs = forceSrs || lower.Contains("networkid");

        var required = isSrs ? RequiredSrs : RequiredCpm;
        var missing = required.Where(r => !lower.Contains(r.ToLowerInvariant())).ToArray();
        if (missing.Length > 0)
            return (false, cols, $"Missing required column(s): {string.Join(", ", missing)}", isSrs ? TenantMode.SRS : TenantMode.CPM);

        return (true, cols, "Header OK", isSrs ? TenantMode.SRS : TenantMode.CPM);
    }
}