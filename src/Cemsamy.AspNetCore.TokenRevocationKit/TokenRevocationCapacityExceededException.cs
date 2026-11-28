namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Exception thrown when the bounded in-memory token revocation store exceeds
/// <see cref="TokenRevocationOptions.MaxInMemoryEntries"/> even after sweeping expired entries.
/// </summary>
public sealed class TokenRevocationCapacityExceededException : Exception
{
    /// <summary>
    /// Initializes a new instance of the <see cref="TokenRevocationCapacityExceededException"/> class.
    /// </summary>
    public TokenRevocationCapacityExceededException()
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="TokenRevocationCapacityExceededException"/> class with a specified error message.
    /// </summary>
    /// <param name="message">The message that describes the error.</param>
    public TokenRevocationCapacityExceededException(string? message)
        : base(message)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="TokenRevocationCapacityExceededException"/> class with a specified
    /// error message and a reference to the inner exception that is the cause of this exception.
    /// </summary>
    /// <param name="message">The error message that explains the reason for the exception.</param>
    /// <param name="innerException">The exception that is the cause of the current exception.</param>
    public TokenRevocationCapacityExceededException(string? message, Exception? innerException)
        : base(message, innerException)
    {
    }
}
