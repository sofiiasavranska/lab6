using System.Net.Http.Json;
using System.Text.Json;
using Crypto.Shared;

const string ServerUrl = "http://localhost:5113";

var rsaService = new RsaService();
var aesService = new AesService();
using var http = new HttpClient { BaseAddress = new Uri(ServerUrl) };

Console.WriteLine("=== Crypto Client (RSA + AES Secure Channel) ===");
Console.WriteLine("Для виходу введіть 'exit'.\n");

while (true)
{
    Console.Write("Введіть повідомлення для сервера: ");
    var userMessage = Console.ReadLine();

    if (string.IsNullOrWhiteSpace(userMessage) || userMessage.Equals("exit", StringComparison.OrdinalIgnoreCase))
        break;

    try
    {
        var keyResponse = await http.GetAsync("/api/crypto-keys/rsa-public-key/random");
        keyResponse.EnsureSuccessStatusCode();

        var rsaId = keyResponse.Headers.GetValues("x-rsa-id").First();
        var publicKey = await keyResponse.Content.ReadFromJsonAsync<string>()
            ?? throw new Exception("Публічний ключ не отримано.");

        var aesKey = aesService.GenerateSecretKey();
        var sessionId = Guid.NewGuid().ToString("N")[..8];

        var sessionPayload = new { SessionId = sessionId, AesKey = aesKey };
        var payloadJson = JsonSerializer.Serialize(sessionPayload);
        var encryptedPayload = rsaService.Encrypt(publicKey, payloadJson);

        using var sessionRequest = new HttpRequestMessage(HttpMethod.Post, "/api/secure/session");
        sessionRequest.Headers.Add("x-rsa-id", rsaId);
        sessionRequest.Content = JsonContent.Create(new { EncryptedPayload = encryptedPayload });

        var sessionResponse = await http.SendAsync(sessionRequest);
        sessionResponse.EnsureSuccessStatusCode();

        var encryptedMessage = aesService.Encrypt(aesKey, userMessage);

        using var msgRequest = new HttpRequestMessage(HttpMethod.Post, "/api/secure/message");
        msgRequest.Headers.Add("x-session-id", sessionId);
        msgRequest.Content = JsonContent.Create(new { EncryptedMessage = encryptedMessage });

        var msgResponse = await http.SendAsync(msgRequest);
        msgResponse.EnsureSuccessStatusCode();

        var msgResult = await msgResponse.Content.ReadFromJsonAsync<EncryptedMessageResponse>()
            ?? throw new Exception("Відповідь сервера порожня.");

        var decryptedReply = aesService.Decrypt(aesKey, msgResult.EncryptedMessage);

        Console.WriteLine($"[OK] Session ID: {sessionId} | RSA ID: {rsaId}");
        Console.WriteLine($"[Зашифрована відповідь]: {msgResult.EncryptedMessage}");
        Console.WriteLine($"[Розшифрована відповідь]: {decryptedReply}\n");
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[Помилка]: {ex.Message}\n");
    }
}

public record EncryptedMessageResponse(string EncryptedMessage);