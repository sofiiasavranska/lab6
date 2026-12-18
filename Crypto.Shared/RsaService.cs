using System.Security.Cryptography;
using System.Text;

namespace Crypto.Shared;

public class RsaKeys
{
    public string PublicKey { get; set; } = string.Empty;
    public string PrivateKey { get; set; } = string.Empty;
}

public interface IRsaService
{
    RsaKeys GenerateCryptoKeys();
    string Encrypt(string publicKey, string plainText);
    string Decrypt(string privateKey, string cipherText);
}

public class RsaService : IRsaService
{
    public RsaKeys GenerateCryptoKeys()
    {
        using var rsa = RSA.Create(2048);
        return new RsaKeys
        {
            PublicKey = Convert.ToBase64String(rsa.ExportRSAPublicKey()),
            PrivateKey = Convert.ToBase64String(rsa.ExportRSAPrivateKey())
        };
    }

    public string Encrypt(string publicKey, string plainText)
    {
        using var rsa = RSA.Create();
        rsa.ImportRSAPublicKey(Convert.FromBase64String(publicKey), out _);

        var dataBytes = Encoding.UTF8.GetBytes(plainText);
        var encryptedBytes = rsa.Encrypt(dataBytes, RSAEncryptionPadding.OaepSHA256);
        return Convert.ToBase64String(encryptedBytes);
    }

    public string Decrypt(string privateKey, string cipherText)
    {
        using var rsa = RSA.Create();
        rsa.ImportRSAPrivateKey(Convert.FromBase64String(privateKey), out _);

        var cipherBytes = Convert.FromBase64String(cipherText);
        var decryptedBytes = rsa.Decrypt(cipherBytes, RSAEncryptionPadding.OaepSHA256);
        return Encoding.UTF8.GetString(decryptedBytes);
    }
}