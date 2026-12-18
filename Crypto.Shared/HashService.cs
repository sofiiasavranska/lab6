using System.Security.Cryptography;
using System.Text;

namespace Crypto.Shared;

public interface IHashService
{
    string ComputeHash(string data);
    bool VerifyHash(string data, string expectedHash);
}

public class HashService : IHashService
{
    public string ComputeHash(string data)
    {
        var bytes = Encoding.UTF8.GetBytes(data);
        var hashBytes = SHA256.HashData(bytes);
        return Convert.ToBase64String(hashBytes);
    }

    public bool VerifyHash(string data, string expectedHash)
    {
        var actualHash = ComputeHash(data);
        return string.Equals(actualHash, expectedHash, StringComparison.Ordinal);
    }
}