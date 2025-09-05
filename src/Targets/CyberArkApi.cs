using System;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using CyberArk.Migrator.Core.Models; // Safe, Platform, Account

namespace CyberArk.Migrator.Targets
{
    public sealed class CyberArkClient
    {
        private readonly HttpClient _http;
        private readonly string _baseUrl;
        private string? _token;

        public CyberArkClient(HttpClient http, string baseUrl)
        {
            _http = http ?? throw new ArgumentNullException(nameof(http));
            _baseUrl = (baseUrl ?? throw new ArgumentNullException(nameof(baseUrl))).TrimEnd('/');
        }

        public async Task AuthenticateAsync(string username, string password, CancellationToken ct)
        {
            // TODO: Replace with your real auth flow (PVWA/PC/SRS) and apply headers accordingly.
            _token = "ok";
            // Example if bearer is needed:
            // _http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", _token);
            await Task.CompletedTask;
        }

        private void RequireAuth()
        {
            if (string.IsNullOrEmpty(_token))
                throw new InvalidOperationException("Not authenticated. Call AuthenticateAsync first.");
        }

        private static StringContent JsonBody(object obj) =>
            new StringContent(JsonSerializer.Serialize(obj), Encoding.UTF8, "application/json");

        // === Safes ===
        public async Task EnsureSafeAsync(Safe safe, CancellationToken ct)
        {
            RequireAuth();
            if (safe == null || string.IsNullOrWhiteSpace(safe.Name))
                throw new ArgumentException("Safe invalid.", nameof(safe));

            // TODO: replace with documented “create safe if not exists” API
            var url = $"{_baseUrl}/api/safes";
            using var body = JsonBody(new { name = safe.Name, description = safe.Description ?? "" });
            var res = await _http.PostAsync(url, body, ct);
            // If your API returns 409 when safe exists, you can ignore it instead of EnsureSuccess
            if (!res.IsSuccessStatusCode && (int)res.StatusCode != 409)
                res.EnsureSuccessStatusCode();
        }

        // === Platforms ===
        public async Task EnsurePlatformAsync(Platform platform, CancellationToken ct)
        {
            RequireAuth();
            if (platform == null || string.IsNullOrWhiteSpace(platform.Name))
                throw new ArgumentException("Platform invalid.", nameof(platform));

            // TODO: replace with documented platform ensure/create endpoint
            var url = $"{_baseUrl}/api/platforms";
            using var body = JsonBody(new { name = platform.Name, technology = platform.Technology ?? "UNKNOWN" });
            var res = await _http.PostAsync(url, body, ct);
            if (!res.IsSuccessStatusCode && (int)res.StatusCode != 409)
                res.EnsureSuccessStatusCode();
        }

        // === Accounts ===
        public async Task ImportAccountAsync(Account account, CancellationToken ct)
        {
            RequireAuth();
            if (account == null)
                throw new ArgumentNullException(nameof(account));

            // TODO: replace with documented account import endpoint
            var url = $"{_baseUrl}/api/accounts";
            using var body = JsonBody(new
            {
                safe = account.Safe,
                platform = account.Platform,
                address = account.Address,
                port = account.Port,
                username = account.Username,
                secret = account.Secret,
                rotatable = account.Rotatable,
                meta = account.Meta
            });
            var res = await _http.PostAsync(url, body, ct);
            res.EnsureSuccessStatusCode();
        }

        /// <summary>
        /// Bulk CSV upload (CPM vs SRS). 'srs' selects schema with networkId.
        /// TODO: Replace endpoint paths with the documented bulk upload routes for your tenant flavor.
        /// </summary>
        public async Task UploadAccountsCsvAsync(byte[] csvBytes, bool srs, CancellationToken ct)
        {
            RequireAuth();
            if (csvBytes == null || csvBytes.Length == 0)
                throw new ArgumentException("CSV payload is empty.", nameof(csvBytes));

            // TODO: swap these for your real endpoints
            var endpoint = srs
                ? $"{_baseUrl}/WebServices/Accounts/Upload"   // SRS bulk-upload path
                : $"{_baseUrl}/WebServices/Accounts/Upload";  // CPM bulk-upload path

            var temp = Path.Combine(Path.GetTempPath(), $"cyberark_migrator_{Guid.NewGuid():N}.csv");
            await System.IO.File.WriteAllBytesAsync(temp, csvBytes, ct);
            try
            {
                using var content = new MultipartFormDataContent();
                await using var fs = new FileStream(temp, FileMode.Open, FileAccess.Read, FileShare.Read);
                var file = new StreamContent(fs);
                file.Headers.ContentType = new MediaTypeHeaderValue("text/csv");
                content.Add(file, "file", "accounts.csv");

                var res = await _http.PostAsync(endpoint, content, ct);
                res.EnsureSuccessStatusCode();
            }
            finally
            {
                try
                {
                    if (System.IO.File.Exists(temp))
                    {
                        var len = new FileInfo(temp).Length;
                        using var z = new FileStream(temp, FileMode.Open, FileAccess.Write, FileShare.None);
                        var buf = new byte[8192]; long w = 0;
                        while (w < len) { var n = (int)Math.Min(buf.Length, len - w); z.Write(buf, 0, n); w += n; }
                        z.Flush(true);
                        z.Close();
                        System.IO.File.Delete(temp);
                    }
                }
                catch { /* best-effort */ }
            }
        }
    }
}
