using System.Globalization;
using CsvHelper;
using CsvHelper.Configuration;
using CyberArk.Migrator.Core.Csv;

namespace CyberArk.Migrator.Infra;

public static class CsvValidators
{
    public static List<CsvAccountRow> LoadValidatedAccounts(Stream csvStream)
    {
        var cfg = new CsvConfiguration(CultureInfo.InvariantCulture)
        {
            DetectColumnCountChanges = true,
            IgnoreBlankLines = true,
            TrimOptions = TrimOptions.Trim,
            BadDataFound = null
        };
        using var reader = new StreamReader(csvStream);
        using var csv = new CsvReader(reader, cfg);
        return csv.GetRecords<CsvAccountRow>().ToList();
    }
}