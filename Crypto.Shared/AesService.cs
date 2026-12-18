using System.Security.Cryptography;
using System.Text;

namespace Crypto.Shared;

public class AesKey
{
    public string Key { get; set; } = string.Empty;
    public string IV { get; set; } = string.Empty;
}

public interface IAesService
{
    AesKey GenerateSecretKey();
    string Encrypt(AesKey aesKey, string plainText);
    string Decrypt(AesKey aesKey, string cipherText);
}

public class AesService : IAesService
{
    public AesKey GenerateSecretKey()
    {
        using var aes = Aes.Create();
        aes.KeySize = 256;
        aes.GenerateKey();
        aes.GenerateIV();

        return new AesKey
        {
            Key = Convert.ToBase64String(aes.Key),
            IV = Convert.ToBase64String(aes.IV)
        };
    }

    public string Encrypt(AesKey aesKey, string plainText)
    {
        using var aes = Aes.Create();
        aes.Key = Convert.FromBase64String(aesKey.Key);
        aes.IV = Convert.FromBase64String(aesKey.IV);

        using var encryptor = aes.CreateEncryptor(aes.Key, aes.IV);
        var plainBytes = Encoding.UTF8.GetBytes(plainText);
        var encryptedBytes = encryptor.TransformFinalBlock(plainBytes, 0, plainBytes.Length);
        return Convert.ToBase64String(encryptedBytes);
    }

    public string Decrypt(AesKey aesKey, string cipherText)
    {
        using var aes = Aes.Create();
        aes.Key = Convert.FromBase64String(aesKey.Key);
        aes.IV = Convert.FromBase64String(aesKey.IV);

        using var decryptor = aes.CreateDecryptor(aes.Key, aes.IV);
        var cipherBytes = Convert.FromBase64String(cipherText);
        var decryptedBytes = decryptor.TransformFinalBlock(cipherBytes, 0, cipherBytes.Length);
        return Encoding.UTF8.GetString(decryptedBytes);
    }
}