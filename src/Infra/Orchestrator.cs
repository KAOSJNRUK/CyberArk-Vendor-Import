using CyberArk.Migrator.Core.Models;

namespace CyberArk.Migrator.Infra;

public static class ImportOrchestrator
{
    public static async Task RunBatchedParallelAsync<T>(
        Func<IEnumerable<T>, CancellationToken, Task> worker,
        IEnumerable<T> items,
        int batchSize,
        int maxDegreeOfParallelism,
        CancellationToken ct)
    {
        var batches = new List<List<T>>();
        var cur = new List<T>(batchSize);
        foreach (var i in items)
        {
            cur.Add(i);
            if (cur.Count >= batchSize) { batches.Add(cur); cur = new List<T>(batchSize); }
        }
        if (cur.Count > 0) batches.Add(cur);

        var sem = new SemaphoreSlim(maxDegreeOfParallelism);
        var tasks = new List<Task>();
        foreach (var b in batches)
        {
            await sem.WaitAsync(ct);
            tasks.Add(Task.Run(async () =>
            {
                try { await worker(b, ct); }
                finally { sem.Release(); }
            }, ct));
        }
        await Task.WhenAll(tasks);
    }
}