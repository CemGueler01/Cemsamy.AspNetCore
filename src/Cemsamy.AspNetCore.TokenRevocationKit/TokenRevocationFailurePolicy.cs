using Microsoft.Extensions.Logging;

namespace Cemsamy.AspNetCore.TokenRevocationKit;

internal static partial class TokenRevocationFailurePolicy
{
    public static bool HandleReadFailure(
        ILogger logger,
        TokenRevocationFailureMode failureMode,
        Exception exception)
    {
        switch (failureMode)
        {
            case TokenRevocationFailureMode.FailClosed:
                LogRedisReadFailClosed(logger, exception);
                return true;

            case TokenRevocationFailureMode.FailOpen:
                LogRedisReadFailOpen(logger, exception);
                return false;

            case TokenRevocationFailureMode.Throw:
                LogRedisReadThrow(logger, exception);
                throw new TokenRevocationStoreException(
                    "Failed to query the Redis token revocation store.",
                    exception);

            default:
                throw new InvalidOperationException(
                    $"Unsupported TokenRevocationFailureMode value '{failureMode}'.");
        }
    }

    public static void HandleWriteFailure(
        ILogger logger,
        TokenRevocationFailureMode failureMode,
        Exception exception)
    {
        switch (failureMode)
        {
            case TokenRevocationFailureMode.FailClosed:
            case TokenRevocationFailureMode.Throw:
                LogRedisWriteThrow(logger, failureMode, exception);
                throw new TokenRevocationStoreException(
                    "Failed to persist the token revocation entry to Redis.",
                    exception);

            case TokenRevocationFailureMode.FailOpen:
                LogRedisWriteFailOpen(logger, exception);
                return;

            default:
                throw new InvalidOperationException(
                    $"Unsupported TokenRevocationFailureMode value '{failureMode}'.");
        }
    }

    [LoggerMessage(
        EventId = 3101,
        Level = LogLevel.Error,
        Message = "Redis token revocation lookup failed; failing closed and treating token as revoked.")]
    private static partial void LogRedisReadFailClosed(ILogger logger, Exception exception);

    [LoggerMessage(
        EventId = 3102,
        Level = LogLevel.Warning,
        Message = "Redis token revocation lookup failed; failing open as explicitly configured.")]
    private static partial void LogRedisReadFailOpen(ILogger logger, Exception exception);

    [LoggerMessage(
        EventId = 3103,
        Level = LogLevel.Error,
        Message = "Redis token revocation lookup failed; throwing TokenRevocationStoreException.")]
    private static partial void LogRedisReadThrow(ILogger logger, Exception exception);

    [LoggerMessage(
        EventId = 3104,
        Level = LogLevel.Error,
        Message = "Redis token revocation write failed under FailureMode {FailureMode}; throwing TokenRevocationStoreException.")]
    private static partial void LogRedisWriteThrow(
        ILogger logger,
        TokenRevocationFailureMode failureMode,
        Exception exception);

    [LoggerMessage(
        EventId = 3105,
        Level = LogLevel.Warning,
        Message = "Redis token revocation write failed; ignoring under explicit FailOpen mode.")]
    private static partial void LogRedisWriteFailOpen(ILogger logger, Exception exception);
}
