using System.Security.Cryptography;
using System.Text;

namespace Cemsamy.AspNetCore.TokenRevocationKit;

internal static class TokenHashUtility
{
    public static string Hash(string token)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(token));
        return Convert.ToHexString(bytes);
    }
}
