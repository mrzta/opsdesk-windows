using Microsoft.Data.Sqlite;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.History;

/// <summary>
/// Indexed SQLite time-series store for host metrics (replaces per-host JSONL).
/// Same public API as <see cref="MetricHistoryStore"/>: 30/90-day charts become single indexed queries.
/// The database file is NTFS-EFS encrypted for the Windows account on a best-effort basis (not DataVault/AES-256-GCM).
/// Legacy <c>history/*.jsonl</c> files migrate automatically on first open.
/// </summary>
public sealed class SqliteMetricStore
{
    private readonly string _dbPath;
    private readonly string _legacyDir;
    private readonly TimeSpan _interval;
    private readonly Func<TimeSpan> _retention;
    private readonly Lock _gate = new();
    private readonly Dictionary<Guid, long> _lastTs = new();
    private DateTimeOffset _lastPrune = DateTimeOffset.UtcNow;
    private bool _migrated;
    private int _migrationAttempts;

    public SqliteMetricStore(string? directory = null, TimeSpan? interval = null, Func<TimeSpan>? retention = null)
    {
        string dir = directory ?? AppDataPaths.Combine("metrics");
        _dbPath = Path.Combine(dir, "metrics.db");
        // Custom directory (tests) keeps its own legacy import source; the real app migrates %LOCALAPPDATA%\OpsDesk\history.
        _legacyDir = directory is null ? AppDataPaths.Combine("history") : Path.Combine(dir, "history");
        _interval = interval ?? TimeSpan.FromSeconds(60);
        _retention = retention ?? (() => TimeSpan.FromDays(30));
    }

    private SqliteConnection Open()
    {
        if (!File.Exists(_dbPath))
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_dbPath)!);
            // Create an empty file and encrypt it before SQLite writes anything, so no plaintext ever hits the disk.
            TryProtectAtRest();
        }
        string connStr = new SqliteConnectionStringBuilder { DataSource = _dbPath, Pooling = false }.ToString();
        var conn = new SqliteConnection(connStr);
        try
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            // WAL + NORMAL: bulk inserts stay fast without fsyncing every commit; durability is fine for metrics.
            cmd.CommandText = "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;";
            cmd.ExecuteNonQuery();
            cmd.CommandText = """
                CREATE TABLE IF NOT EXISTS samples(
                  host TEXT NOT NULL, ts INTEGER NOT NULL,
                  cpu REAL NOT NULL, mem REAL NOT NULL, disk REAL NOT NULL,
                  rx REAL NOT NULL, tx REAL NOT NULL, load REAL NOT NULL, online INTEGER NOT NULL,
                  PRIMARY KEY (host, ts));
                CREATE INDEX IF NOT EXISTS idx_samples_host_ts ON samples(host, ts);
                """;
            cmd.ExecuteNonQuery();
        }
        catch
        {
            conn.Dispose();
            throw;
        }
        return conn;
    }

    private void TryProtectAtRest()
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            // NTFS transparent encryption (EFS) for the Windows account; best effort, skipped on Home/FAT32.
            File.WriteAllBytes(_dbPath, []);
            File.Encrypt(_dbPath);
        }
        catch { }
    }

    private void EnsureMigrated()
    {
        if (_migrated) return;
        // Retry a failed migration a few times instead of silently giving up on the first error.
        if (++_migrationAttempts >= 3) _migrated = true;
        if (!Directory.Exists(_legacyDir)) { _migrated = true; return; }
        string[] files;
        try { files = Directory.GetFiles(_legacyDir, "*.jsonl"); }
        catch (IOException) { return; }
        if (files.Length == 0) return;
        try
        {
            using SqliteConnection conn = Open();
            using SqliteTransaction tx = conn.BeginTransaction();
            foreach (string file in files)
            {
                if (!Guid.TryParseExact(Path.GetFileNameWithoutExtension(file), "N", out Guid hostId)) continue;
                foreach (string line in File.ReadLines(file))
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    try
                    {
                        MetricSample? s = System.Text.Json.JsonSerializer.Deserialize(line, HistoryJsonContext.Default.MetricSample);
                        if (s is not null) Insert(conn, tx, hostId, s);
                    }
                    catch (System.Text.Json.JsonException) { }
                }
            }
            tx.Commit();
            Directory.Move(_legacyDir, _legacyDir + "-migrated-" + DateTime.Now.ToString("yyyyMMdd"));
            _migrated = true;
        }
        catch (Exception ex) when (ex is IOException or SqliteException or UnauthorizedAccessException)
        {
            OpsDesk.Core.Logging.AppLog.Warn("History", OpsDesk.Core.Logging.LogEvents.ActionFailed, $"Metric history migration failed (attempt {_migrationAttempts}): {ex.GetType().Name}");
        }
    }

    private static void Insert(SqliteConnection conn, SqliteTransaction? tx, Guid hostId, MetricSample s)
    {
        using SqliteCommand cmd = conn.CreateCommand();
        if (tx is not null) cmd.Transaction = tx;
        cmd.CommandText = "INSERT OR IGNORE INTO samples(host,ts,cpu,mem,disk,rx,tx,load,online) VALUES ($h,$t,$c,$m,$d,$r,$x,$l,$o)";
        cmd.Parameters.AddWithValue("$h", hostId.ToString("N"));
        cmd.Parameters.AddWithValue("$t", s.T.ToUnixTimeMilliseconds());
        cmd.Parameters.AddWithValue("$c", s.Cpu);
        cmd.Parameters.AddWithValue("$m", s.Mem);
        cmd.Parameters.AddWithValue("$d", s.Disk);
        cmd.Parameters.AddWithValue("$r", s.Rx);
        cmd.Parameters.AddWithValue("$x", s.Tx);
        cmd.Parameters.AddWithValue("$l", s.Load1);
        cmd.Parameters.AddWithValue("$o", s.Online ? 1 : 0);
        cmd.ExecuteNonQuery();
    }

    public int Prune()
    {
        lock (_gate)
        {
            _lastPrune = DateTimeOffset.UtcNow;
            EnsureMigrated();
            long cutoff = (DateTimeOffset.UtcNow - _retention()).ToUnixTimeMilliseconds();
            try
            {
                using SqliteConnection conn = Open();
                using SqliteCommand cmd = conn.CreateCommand();
                cmd.CommandText = "DELETE FROM samples WHERE ts < $c";
                cmd.Parameters.AddWithValue("$c", cutoff);
                return cmd.ExecuteNonQuery();
            }
            catch (Exception ex) when (ex is IOException or SqliteException or UnauthorizedAccessException) { return 0; }
        }
    }

    public long DiskBytes()
    {
        try
        {
            long total = File.Exists(_dbPath) ? new FileInfo(_dbPath).Length : 0;
            if (Directory.Exists(_legacyDir))
                total += Directory.EnumerateFiles(_legacyDir, "*.jsonl").Sum(f => new FileInfo(f).Length);
            return total;
        }
        catch (IOException) { return 0; }
    }

    public void Record(HostMetrics m)
    {
        lock (_gate)
        {
            EnsureMigrated();
            if (DateTimeOffset.UtcNow - _lastPrune > TimeSpan.FromHours(6)) Prune();
            long ts = m.TimestampUtc.ToUnixTimeMilliseconds();
            if (_lastTs.TryGetValue(m.HostId, out long last) && ts - last < (long)_interval.TotalMilliseconds) return;
            MetricSample sample = new(
                m.TimestampUtc,
                Math.Round(m.CpuUsagePercent, 1),
                Math.Round(m.MemoryUsagePercent, 1),
                Math.Round(m.Disks.Count > 0 ? m.Disks.Max(d => d.UsagePercent) : 0, 1),
                Math.Round(m.NetworkRxBytesPerSec),
                Math.Round(m.NetworkTxBytesPerSec),
                m.LoadAverage1,
                m.IsOnline);
            try
            {
                using SqliteConnection conn = Open();
                Insert(conn, null, m.HostId, sample);
                _lastTs[m.HostId] = ts;
            }
            catch (Exception ex) when (ex is IOException or SqliteException or UnauthorizedAccessException) { }
        }
    }

    public IReadOnlyList<MetricSample> Query(Guid hostId, TimeSpan window)
    {
        lock (_gate)
        {
            EnsureMigrated();
            long since = (DateTimeOffset.UtcNow - window).ToUnixTimeMilliseconds();
            var list = new List<MetricSample>();
            try
            {
                using SqliteConnection conn = Open();
                using SqliteCommand cmd = conn.CreateCommand();
                cmd.CommandText = "SELECT ts,cpu,mem,disk,rx,tx,load,online FROM samples WHERE host=$h AND ts>=$s ORDER BY ts";
                cmd.Parameters.AddWithValue("$h", hostId.ToString("N"));
                cmd.Parameters.AddWithValue("$s", since);
                using SqliteDataReader r = cmd.ExecuteReader();
                while (r.Read())
                {
                    list.Add(new MetricSample(
                        DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(0)),
                        r.GetDouble(1), r.GetDouble(2), r.GetDouble(3),
                        r.GetDouble(4), r.GetDouble(5), r.GetDouble(6), r.GetInt32(7) != 0));
                }
            }
            catch (Exception ex) when (ex is IOException or SqliteException or UnauthorizedAccessException) { }
            return list;
        }
    }
}
