using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using CyberArk.Migrator.Core.Models;

namespace CyberArk.Migrator.Connectors;

// Stubs if you later choose to pull directly from vendor APIs.
public sealed class DelineaProvider : ISourceProvider
{
    public string Name => "Delinea";

    public Task AuthenticateAsync(CancellationToken ct) => Task.CompletedTask;

    public async IAsyncEnumerable<Account> ExportAccountsAsync([EnumeratorCancellation] CancellationToken ct)
    {
        // sample account
        yield return new Account
        {
            Safe      = "CORP-UNIX",
            Platform  = "UnixSSH",
            Address   = "server01",
            Port      = 22,
            Username  = "root",
            Secret    = "dummy",
            Rotatable = true
        };
        await Task.CompletedTask;
    }
}