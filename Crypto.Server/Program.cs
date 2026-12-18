using System.Collections.Concurrent;
using System.Text.Json;
using Crypto.Shared;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();
builder.Services.AddSingleton<IRsaService, RsaService>();
builder.Services.AddSingleton<IAesService, AesService>();

var app = builder.Build();

app.UseSwagger();
app.UseSwaggerUI();

var rsaKeysStorage = new ConcurrentDictionary<int, RsaKeys>();
var sessionsStorage = new ConcurrentDictionary<string, AesKey>();
int nextRsaId = 0;

var rsaService = app.Services.GetRequiredService<IRsaService>();
var aesService = app.Services.GetRequiredService<IAesService>();

// При старті сервер генерує 10 пар RSA-ключів
for (int i = 0; i < 10; i++)
{
    var id = Interlocked.Increment(ref nextRsaId);
    rsaKeysStorage[id] = rsaService.GenerateCryptoKeys();
}


app.MapPost("/api/crypto-keys/generate/rsa-keys", () =>
{
    try
    {
        var id = Interlocked.Increment(ref nextRsaId);
        rsaKeysStorage[id] = rsaService.GenerateCryptoKeys();
        return Results.Ok(new { id });
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

app.MapGet("/api/crypto-keys/rsa-public-key/{id:int}", (int id) =>
{
    if (!rsaKeysStorage.TryGetValue(id, out var keys))
    {
        return Results.NotFound(new { error = $"RSA key pair with id={id} not found." });
    }

    return Results.Ok(keys.PublicKey);
});


app.MapGet("/api/crypto-keys/rsa-public-key/random", (HttpContext ctx) =>
{
    var keysList = rsaKeysStorage.ToArray();
    var randomPair = keysList[Random.Shared.Next(keysList.Length)];
    ctx.Response.Headers["x-rsa-id"] = randomPair.Key.ToString();
    return Results.Ok(randomPair.Value.PublicKey);
});

app.MapPost("/api/secure/session", (HttpContext ctx, SessionInitRequest req) =>
{
    if (!ctx.Request.Headers.TryGetValue("x-rsa-id", out var rsaIdHeader) ||
        !int.TryParse(rsaIdHeader, out var rsaId) ||
        !rsaKeysStorage.TryGetValue(rsaId, out var rsaKeys))
    {
        return Results.BadRequest(new { error = "Invalid or missing x-rsa-id header." });
    }

    var decryptedJson = rsaService.Decrypt(rsaKeys.PrivateKey, req.EncryptedPayload);
    var payload = JsonSerializer.Deserialize<SessionPayload>(decryptedJson);
    if (payload is null || string.IsNullOrWhiteSpace(payload.SessionId) || payload.AesKey is null)
    {
        return Results.BadRequest(new { error = "Invalid session payload." });
    }

    sessionsStorage[payload.SessionId] = payload.AesKey;
    return Results.Ok(new { message = "Session key saved." });
});

app.MapPost("/api/secure/message", (HttpContext ctx, EncryptedMessageRequest req) =>
{
    if (!ctx.Request.Headers.TryGetValue("x-session-id", out var sessionId) ||
        !sessionsStorage.TryGetValue(sessionId.ToString(), out var aesKey))
    {
        return Results.BadRequest(new { error = "Invalid or missing x-session-id header." });
    }

    var plainText = aesService.Decrypt(aesKey, req.EncryptedMessage);
    var responseText = $"{plainText}. Received: {DateTime.Now:yyyy-MM-dd HH:mm:ss}";
    var encryptedResponse = aesService.Encrypt(aesKey, responseText);

    return Results.Ok(new { encryptedMessage = encryptedResponse });
});

app.Run();

public record SessionInitRequest(string EncryptedPayload);
public record SessionPayload(string SessionId, Crypto.Shared.AesKey AesKey);
public record EncryptedMessageRequest(string EncryptedMessage);