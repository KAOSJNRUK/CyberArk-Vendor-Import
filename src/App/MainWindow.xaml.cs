using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using Microsoft.Win32;
using Microsoft.Extensions.DependencyInjection;
using System.Text;
using System.Net.Http;

using CyberArk.Migrator.Core.Csv;
using CyberArk.Migrator.Core.Models;
using CyberArk.Migrator.Core.Security;
using CyberArk.Migrator.Core.Validation;
using CyberArk.Migrator.Infra;
using CyberArk.Migrator.Agent;
using CyberArk.Migrator.Targets;

namespace CyberArk.Migrator.App
{
    public partial class MainWindow : Window
    {
        private readonly CryptoService _crypto = new(new DpapiKekProvider());
        private byte[]? _dekWrapped;
        private string? _csvPath;
        private string? _encPath;
        private string? _mapPath;
        private string? _auditBase;
        private CancellationTokenSource? _cts;

        // UI validation state (for upload buttons)
        private TenantMode _mode = TenantMode.CPM;
        private bool _csvValid = false;

        public MainWindow()
        {
            InitializeComponent();
            Log("Ready.");
            UpdateUiState();
        }

        private void UpdateUiState()
        {
            var canUpload = _csvValid && !string.IsNullOrWhiteSpace(_csvPath);
            Dispatcher.Invoke(() =>
            {
                var p = (System.Windows.Controls.Button)FindName("btnUploadP");
                var s = (System.Windows.Controls.Button)FindName("btnUploadSrs");
                if (p != null) p.IsEnabled = canUpload;
                if (s != null) s.IsEnabled = canUpload;
            });
        }

        private void AfterCsvChosen(byte[] csvBytes)
        {
            var forceSrs = chkSrs.IsChecked == true;
            var (ok, _, msg, mode) = CsvSchema.Inspect(csvBytes, forceSrs);
            _csvValid = ok;
            _mode = mode;
            Log($"CSV check ({_mode}): {(ok ? "OK" : "INVALID")} - {msg}");
            UpdateUiState();
        }

        private void Log(string m)
        {
            Dispatcher.Invoke(() =>
            {
                txtLog.AppendText($"[{DateTime.Now:HH:mm:ss}] {m}{Environment.NewLine}");
                txtLog.ScrollToEnd();
            });
        }

        private void SelectCsv_Click(object s, RoutedEventArgs e)
        {
            var dlg = new OpenFileDialog { Filter = "CSV (*.csv)|*.csv|All files (*.*)|*.*" };
            if (dlg.ShowDialog() == true)
            {
                _csvPath = dlg.FileName;
                txtCsv.Text = $"CSV: {_csvPath}";
                var bytes = File.ReadAllBytes(_csvPath);
                AfterCsvChosen(bytes);
            }
        }

        private async void EncryptCsv_Click(object s, RoutedEventArgs e)
        {
            if (string.IsNullOrWhiteSpace(_csvPath) || !File.Exists(_csvPath)) { Log("Pick a CSV first."); return; }
            var (dek, wrapped) = _crypto.NewDek(); _dekWrapped = wrapped;
            _encPath = _csvPath + ".enc";
            await AesGcmFile.EncryptAsync(_csvPath, _encPath, dek, Encoding.UTF8.GetBytes("accounts.csv;v1"));
            txtEnc.Text = $"ENC: {_encPath}"; Log($"Encrypted -> {_encPath}");
        }

        private void SelectMapping_Click(object s, RoutedEventArgs e)
        {
            var dlg = new OpenFileDialog { Filter = "JSON (*.json)|*.json|All files (*.*)|*.*" };
            if (dlg.ShowDialog() == true) { _mapPath = dlg.FileName; txtMapping.Text = $"MAP: {_mapPath}"; }
        }

        private void SelectAudit_Click(object s, RoutedEventArgs e)
        {
            var dlg = new SaveFileDialog { Filter = "CSV (*.csv)|*.csv|All files (*.*)|*.*", FileName = "audit.csv" };
            if (dlg.ShowDialog() == true) { _auditBase = dlg.FileName; txtAudit.Text = $"AUDIT: {_auditBase}"; }
        }

        private int N(string s, int d) => int.TryParse(s, out var n) && n > 0 ? n : d;

        private async Task<System.Collections.Generic.List<Account>> LoadAccountsAsync(string encPath, CancellationToken ct)
        {
            if (_dekWrapped is null) { Log("Encrypt CSV first to establish DEK."); return new(); }
            var dek = new DpapiKekProvider().UnwrapKey(_dekWrapped);
            var bytes = await AesGcmFile.DecryptAsync(encPath, dek, Encoding.UTF8.GetBytes("accounts.csv;v1"));
            using var ms = new MemoryStream(bytes);
            var rows = CsvValidators.LoadValidatedAccounts(ms);

            if (!string.IsNullOrWhiteSpace(_mapPath) && File.Exists(_mapPath))
            {
                var json = await File.ReadAllTextAsync(_mapPath, ct);
                var agent = new MappingAgent("Vendor", json);
                var plan = await agent.BuildPlanAsync(Array.Empty<System.Collections.Generic.Dictionary<string, object?>>(), ct);
                var dicts = rows.Select(r => new System.Collections.Generic.Dictionary<string, object?>
                {
                    ["safe"] = r.Safe,
                    ["platform"] = r.Platform,
                    ["address"] = r.Address,
                    ["port"] = r.Port,
                    ["username"] = r.Username,
                    ["secret_enc"] = r.SecretEnc,
                    ["rotatable"] = r.Rotatable
                });
                return (await agent.ExecuteAsync(dicts, plan, ct)).ToList();
            }

            return rows.Select(r => new Account
            {
                Safe = r.Safe,
                Platform = r.Platform,
                Address = r.Address,
                Port = r.Port,
                Username = r.Username,
                Secret = r.SecretEnc,
                Rotatable = r.Rotatable
            }).ToList();
        }

        // ===== Upload buttons =====
        private async void UploadP_Click(object s, RoutedEventArgs e) => await UploadCsvAsync(pcloud: true);
        private async void UploadSrs_Click(object s, RoutedEventArgs e) => await UploadCsvAsync(pcloud: false);

        private async Task UploadCsvAsync(bool pcloud)
        {
            if (string.IsNullOrWhiteSpace(_csvPath) || !File.Exists(_csvPath)) { Log("Pick a CSV first."); return; }
            var csvBytes = await File.ReadAllBytesAsync(_csvPath);
            var forceSrs = chkSrs.IsChecked == true;
            var (ok, _, msg, mode) = CsvSchema.Inspect(csvBytes, forceSrs);
            if (!ok)
            {
                Log($"CSV invalid ({mode}): {msg}");
                MessageBox.Show(this, msg, "CSV validation", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            using var audit = new AuditWriter(_auditBase ?? System.IO.Path.Combine(Path.GetDirectoryName(_csvPath) ?? ".", "upload-audit"));

            var services = new ServiceCollection()
                .AddHttpClients()
                .AddSingleton(new AppSettings
                {
                    PCloud = new EndpointSettings { BaseUrl = tbPBase.Text, Username = tbPUser.Text, Password = tbPPass.Password },
                    SelfHosted = new EndpointSettings { BaseUrl = tbSBase.Text, Username = tbSUser.Text, Password = tbSPass.Password }
                }).BuildServiceProvider();

            var http = services.GetRequiredService<IHttpClientFactory>().CreateClient("cyberark");
            var api = new CyberArk.Migrator.Targets.CyberArkClient(http, pcloud ? tbPBase.Text : tbSBase.Text);
            await api.AuthenticateAsync(pcloud ? tbPUser.Text : tbSUser.Text, pcloud ? tbPPass.Password : tbSPass.Password, CancellationToken.None);

            var isSrs = (mode == TenantMode.SRS);
            await api.UploadAccountsCsvAsync(csvBytes, isSrs, CancellationToken.None);

            audit.Write(new(DateTimeOffset.UtcNow, "upload-csv", isSrs ? "SRS" : "CPM", "ok"));
            Log($"Uploaded CSV via API ({(isSrs ? "SRS" : "CPM")}).");
        }

        // ===== Import pipeline =====
        private async Task RunAsync(bool pcloud)
        {
            if (string.IsNullOrWhiteSpace(_encPath) || !File.Exists(_encPath)) { Log("Encrypted file not found."); return; }
            if (string.IsNullOrWhiteSpace(_auditBase)) { Log("Choose audit file."); return; }

            _cts?.Cancel(); _cts = new(); var ct = _cts.Token; pb.Value = 0;

            var batch = N(tbBatch.Text, 50);
            var dop = N(tbDop.Text, 4);

            var services = new ServiceCollection().AddHttpClients().AddSingleton(new AppSettings
            {
                PCloud = new EndpointSettings { BaseUrl = tbPBase.Text, Username = tbPUser.Text, Password = tbPPass.Password },
                SelfHosted = new EndpointSettings { BaseUrl = tbSBase.Text, Username = tbSUser.Text, Password = tbSPass.Password }
            }).BuildServiceProvider();

            using var audit = new AuditWriter(_auditBase!);
            ITargetProvider target = pcloud ? new PCloudTarget(services, audit) : new SelfHostedTarget(services, audit);

            await target.AuthenticateAsync(ct);

            var accounts = await LoadAccountsAsync(_encPath!, ct);
            if (accounts.Count == 0) { Log("No accounts."); return; }

            var safes = accounts.Select(a => new Safe { Name = a.Safe }).DistinctBy(x => x.Name);
            var plats = accounts.Select(a => new Platform { Name = a.Platform, Technology = "UNKNOWN" }).DistinctBy(x => x.Name);
            await target.EnsureSafesAsync(safes, ct);
            await target.EnsurePlatformsAsync(plats, ct);

            int processed = 0; int total = accounts.Count;
            var batches = accounts.Chunk(batch).Select(x => x.ToList()).ToList();

            var sem = new System.Threading.SemaphoreSlim(dop);
            var tasks = new System.Collections.Generic.List<Task>();
            foreach (var b in batches)
            {
                await sem.WaitAsync(ct);
                tasks.Add(Task.Run(async () => {
                    try { await target.ImportAccountsAsync(b, ct); }
                    finally
                    {
                        System.Threading.Interlocked.Add(ref processed, b.Count);
                        Dispatcher.Invoke(() => pb.Value = (double)processed / total * 100.0);
                        sem.Release();
                    }
                }, ct));
            }
            await Task.WhenAll(tasks);
            Log($"Done. {processed}/{total} (batch={batch}, dop={dop}).");
        }

        private async void RunP_Click(object s, RoutedEventArgs e) => await RunAsync(true);
        private async void RunS_Click(object s, RoutedEventArgs e) => await RunAsync(false);
        private void Cancel_Click(object s, RoutedEventArgs e) => _cts?.Cancel();
    }
}
