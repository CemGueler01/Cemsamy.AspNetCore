using System.Buffers;
using System.Security.Cryptography;
using System.Text;

namespace Cemsamy.AspNetCore.TokenRevocationKit;

internal static class TokenHashUtility
{
    private const int StackAllocThresholdBytes = 512;

    public static string ComputePrefixedKey(string token, string keyPrefix, string? hashKey)
    {
        var hexDigest = ComputeHexDigest(token, hashKey);
        return string.Concat(keyPrefix, hexDigest);
    }

    public static string ComputeHexDigest(string token, string? hashKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(token);

        var maxByteCount = Encoding.UTF8.GetMaxByteCount(token.Length);
        byte[]? rentedTokenBuffer = null;
        Span<byte> tokenBytes = maxByteCount <= StackAllocThresholdBytes
            ? stackalloc byte[maxByteCount]
            : (rentedTokenBuffer = ArrayPool<byte>.Shared.Rent(maxByteCount));

        try
        {
            var actualBytes = Encoding.UTF8.GetBytes(token, tokenBytes);
            var payload = tokenBytes[..actualBytes];

            Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
            if (!string.IsNullOrEmpty(hashKey))
            {
                HashWithHmacSha256(payload, hashKey, hash);
            }
            else
            {
                SHA256.HashData(payload, hash);
            }

            return Convert.ToHexStringLower(hash);
        }
        finally
        {
            if (rentedTokenBuffer is not null)
            {
                CryptographicOperations.ZeroMemory(rentedTokenBuffer);
                ArrayPool<byte>.Shared.Return(rentedTokenBuffer);
            }
        }
    }

    private static void HashWithHmacSha256(ReadOnlySpan<byte> payload, string hashKey, Span<byte> destination)
    {
        var maxKeyBytes = Encoding.UTF8.GetMaxByteCount(hashKey.Length);
        byte[]? rentedKeyBuffer = null;
        Span<byte> keyBytes = maxKeyBytes <= StackAllocThresholdBytes
            ? stackalloc byte[maxKeyBytes]
            : (rentedKeyBuffer = ArrayPool<byte>.Shared.Rent(maxKeyBytes));

        try
        {
            var actualKeyBytes = Encoding.UTF8.GetBytes(hashKey, keyBytes);
            HMACSHA256.HashData(keyBytes[..actualKeyBytes], payload, destination);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBytes);
            if (rentedKeyBuffer is not null)
            {
                ArrayPool<byte>.Shared.Return(rentedKeyBuffer);
            }
        }
    }
}
