namespace Cemsamy.AspNetCore.TokenRevocationKit;

/// <summary>
/// Backing store strategy for token revocation.
/// </summary>
public enum TokenRevocationProvider
{
    InMemory,
    Redis,
    Hybrid
}
