using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Crypto.Shared;

const string ServerUrl = "http://localhost:5113";

var rsaService = new RsaService();
var aesService = new AesService();
var hashService = new HashService();

using var http = new HttpClient { BaseAddress = new Uri(ServerUrl) };

string? sessionId = null;
AesKey? aesKey = null;

async Task CreateNewSessionAsync()
{
    Console.WriteLine("\n[Client] Створення нової захищеної сесії...");

    var keyResponse = await http.GetAsync("/api/crypto-keys/rsa-public-key/random");
    keyResponse.EnsureSuccessStatusCode();

    var rsaId = keyResponse.Headers.GetValues("x-rsa-id").First();
    var publicKey = await keyResponse.Content.ReadFromJsonAsync<string>()
        ?? throw new Exception("Не вдалося отримати публічний ключ RSA.");

aesKey = aesService.GenerateSecretKey();
    sessionId = Guid.NewGuid().ToString();

    var payloadJson = JsonSerializer.Serialize(new { SessionId = sessionId, AesKey = aesKey });
    var encryptedPayload = rsaService.Encrypt(publicKey, payloadJson);

    var sessionRequest = new HttpRequestMessage(HttpMethod.Post, "/api/secure/session")
    {
        Content = JsonContent.Create(new { EncryptedPayload = encryptedPayload })
    };
    sessionRequest.Headers.Add("x-rsa-id", rsaId);

    var sessionResponse = await http.SendAsync(sessionRequest);
    sessionResponse.EnsureSuccessStatusCode();

    var sessionResult = await sessionResponse.Content.ReadFromJsonAsync<SessionCreatedResponse>();
    var localExpired = sessionResult?.ExpiredAt.ToLocalTime();

    Console.WriteLine($"[Client] Нову сесію створено! ID: {sessionId}");
    Console.WriteLine($"[Client] Дійсна до (локальний час): {localExpired:HH:mm:ss}");
}

async Task<HttpResponseMessage> SendEncryptedMessageAsync(string message)
{
    var encryptedMessage = aesService.Encrypt(aesKey!, message);
    var messageHash = hashService.ComputeHash(message);

    var request = new HttpRequestMessage(HttpMethod.Post, "/api/secure/message")
    {
        Content = JsonContent.Create(new { EncryptedMessage = encryptedMessage })
    };
    request.Headers.Add("x-session-id", sessionId);
    request.Headers.Add("x-hash", messageHash);

    return await http.SendAsync(request);
}

await CreateNewSessionAsync();

while (true)
{
    Console.Write("\nВведи повідомлення (або 'exit' для виходу): ");
    var input = Console.ReadLine();

    if (string.Equals(input, "exit", StringComparison.OrdinalIgnoreCase))
        break;

    if (string.IsNullOrWhiteSpace(input))
        continue;

    var response = await SendEncryptedMessageAsync(input);

    if ((int)response.StatusCode == 440)
    {
        Console.WriteLine("[Client] Отримано статус 440 (Session Expired)! Перестворюємо сесію та повторюємо запит...");
        await CreateNewSessionAsync();
        response = await SendEncryptedMessageAsync(input);
    }

    if (!response.IsSuccessStatusCode)
    {
        var error = await response.Content.ReadAsStringAsync();
        Console.WriteLine($"[Client] Помилка {(int)response.StatusCode}: {error}");
        continue;
    }

    var result = await response.Content.ReadFromJsonAsync<ServerMessageResponse>();
    if (result is null)
        continue;

    var decryptedResponse = aesService.Decrypt(aesKey!, result.EncryptedMessage);
    var isValidHash = hashService.VerifyHash(decryptedResponse, result.Hash);

    Console.WriteLine($"[Server] {decryptedResponse}");
    Console.WriteLine($"[Client] Цілісність відповіді (SHA-256): {(isValidHash ? "ПІДТВЕРДЖЕНО" : "ПОРУШЕНО")}");
}

public record SessionCreatedResponse(string Message, DateTime ExpiredAt);
public record ServerMessageResponse(string EncryptedMessage, string Hash);