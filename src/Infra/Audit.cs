using System.Text;
using System.Text.Json;

namespace CyberArk.Migrator.Infra;

public record AuditRecord(DateTimeOffset Ts, string Action, string Id, string Outcome, string? Message = null);

public sealed class AuditWriter : IDisposable
{
    private readonly StreamWriter _csv;
    private readonly StreamWriter _jsonl;
    private readonly object _lock = new();
    private bool _header;

    public AuditWriter(string basePath)
    {
        var csvPath = basePath.EndsWith(".csv", StringComparison.OrdinalIgnoreCase) ? basePath : basePath + ".csv";
        var jsonlPath = basePath + ".jsonl";
        _csv = new StreamWriter(csvPath, append: false, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        _jsonl = new StreamWriter(jsonlPath, append: false, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    }

    public void Write(AuditRecord rec)
    {
        lock (_lock)
        {
            if (!_header)
            {
                _csv.WriteLine("ts,action,id,outcome,message");
                _header = true;
            }

            var msg = rec.Message?.Replace("\"", "\"\"") ?? string.Empty;
            _csv.WriteLine($"{rec.Ts:o},{rec.Action},{rec.Id},{rec.Outcome},\"{msg}\"");
            _csv.Flush();

            _jsonl.WriteLine(JsonSerializer.Serialize(rec));
            _jsonl.Flush();
        }
    }

    public void Dispose()
    {
        _csv.Dispose();
        _jsonl.Dispose();
    }
}