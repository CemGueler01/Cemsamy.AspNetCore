using System.Security.Cryptography;
using System.Text;

namespace Cemsamy.AspNetCore.TokenRevocationKit;

internal static class TokenHashUtility
{
    public static string Hash(string token)
    {
        using var sha256 = SHA256.Create();
        var bytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(token));
        return Convert.ToHexString(bytes);
    }
}
