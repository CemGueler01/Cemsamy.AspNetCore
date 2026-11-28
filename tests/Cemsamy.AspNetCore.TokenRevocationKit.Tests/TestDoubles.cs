using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;

namespace Cemsamy.AspNetCore.TokenRevocationKit.Tests;

internal sealed class FakeRedisRevocationStore : ITokenRevocationRedisStore
{
    private readonly ConcurrentDictionary<string, (long ExpiresAtMs, TimeSpan Ttl)> _entries = new(StringComparer.Ordinal);
    private int _setCalls;
    private int _getCalls;

    public Func<string, long, TimeSpan, CancellationToken, Task>? OnSetAsync { get; set; }
    public Func<string, CancellationToken, Task<TokenRevocationLookupResult>>? OnGetAsync { get; set; }

    public int SetCallCount => Volatile.Read(ref _setCalls);
    public int GetCallCount => Volatile.Read(ref _getCalls);
    public IReadOnlyDictionary<string, (long ExpiresAtMs, TimeSpan Ttl)> Entries => _entries;

    public void SeedEntry(string key, long expiresAtUnixMs, TimeSpan ttl)
    {
        _entries[key] = (expiresAtUnixMs, ttl);
    }

    public async Task SetRevocationAsync(
        string key,
        long expiresAtUnixMilliseconds,
        TimeSpan ttl,
        CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _setCalls);

        if (OnSetAsync is not null)
        {
            await OnSetAsync(key, expiresAtUnixMilliseconds, ttl, cancellationToken);
            return;
        }

        cancellationToken.ThrowIfCancellationRequested();

        _entries.AddOrUpdate(
            key,
            _ => (expiresAtUnixMilliseconds, ttl),
            (_, existing) => existing.ExpiresAtMs >= expiresAtUnixMilliseconds
                ? existing
                : (expiresAtUnixMilliseconds, ttl > existing.Ttl ? ttl : existing.Ttl));
    }

    public async Task<TokenRevocationLookupResult> TryGetRevocationAsync(
        string key,
        CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _getCalls);

        if (OnGetAsync is not null)
        {
            return await OnGetAsync(key, cancellationToken);
        }

        cancellationToken.ThrowIfCancellationRequested();

        return _entries.TryGetValue(key, out var entry)
            ? new TokenRevocationLookupResult(true, entry.ExpiresAtMs)
            : new TokenRevocationLookupResult(false, 0);
    }
}

internal sealed class RecordingLogger<T> : ILogger<T>
{
    private readonly ConcurrentQueue<string> _messages = new();

    public IReadOnlyCollection<string> Messages => _messages.ToArray();

    public IDisposable BeginScope<TState>(TState state) where TState : notnull => NullScope.Instance;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(
        LogLevel logLevel,
        EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter)
    {
        var message = formatter(state, exception);
        if (exception is not null)
        {
            message = $"{message} | EX: {exception.Message}";
        }

        _messages.Enqueue(message);
    }

    private sealed class NullScope : IDisposable
    {
        public static readonly NullScope Instance = new();
        public void Dispose()
        {
        }
    }
}
