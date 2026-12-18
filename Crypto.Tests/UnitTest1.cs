using Crypto.Shared;

namespace Crypto.Tests;

public class CryptoServicesTests
{
    [Fact]
    public void RsaService_EncryptAndDecrypt_ReturnsOriginalText()
    {
        var rsaService = new RsaService();
        var keys = rsaService.GenerateCryptoKeys();
        var originalText = "Hello RSA encryption!";

        var encrypted = rsaService.Encrypt(keys.PublicKey, originalText);
        var decrypted = rsaService.Decrypt(keys.PrivateKey, encrypted);

        Assert.NotEqual(originalText, encrypted);
        Assert.Equal(originalText, decrypted);
    }

    [Fact]
    public void AesService_EncryptAndDecrypt_ReturnsOriginalText()
    {
        var aesService = new AesService();
        var key = aesService.GenerateSecretKey();
        var originalText = "Hello AES encryption!";

        var encrypted = aesService.Encrypt(key, originalText);
        var decrypted = aesService.Decrypt(key, encrypted);

        Assert.NotEqual(originalText, encrypted);
        Assert.Equal(originalText, decrypted);
    }
}