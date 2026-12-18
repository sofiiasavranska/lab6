using System.Collections.Concurrent;
using System.Text.Json;
using Crypto.Shared;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();
builder.Services.AddSingleton<IRsaService, RsaService>();
builder.Services.AddSingleton<IAesService, AesService>();
builder.Services.AddSingleton<IHashService, HashService>();

var app = builder.Build();

app.UseSwagger();
app.UseSwaggerUI();

const int SessionExpiredInMinutes = 1;

var rsaKeysStorage = new ConcurrentDictionary<int, RsaKeys>();
var sessionsStorage = new ConcurrentDictionary<string, Session>();
int nextRsaId = 0;

var rsaService = app.Services.GetRequiredService<IRsaService>();
var aesService = app.Services.GetRequiredService<IAesService>();
var hashService = app.Services.GetRequiredService<IHashService>();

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
        return Results.NotFound(new { error = $"RSA key pair with id={id} not found." });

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
        return Results.BadRequest(new { error = "Invalid session payload." });

    var session = new Session
    {
        SessionId = payload.SessionId,
        AesKey = payload.AesKey,
        ExpiredAt = DateTime.UtcNow.AddMinutes(SessionExpiredInMinutes),
        IsValid = true
    };

    sessionsStorage[payload.SessionId] = session;
    return Results.Ok(new
    {
        message = "Session key saved.",
        expiredAt = session.ExpiredAt
    });
});


app.MapPost("/api/secure/message", (HttpContext ctx, EncryptedMessageRequest req) =>
{
    if (!ctx.Request.Headers.TryGetValue("x-session-id", out var sessionId) ||
        !sessionsStorage.TryGetValue(sessionId.ToString(), out var session))
    {
        return Results.BadRequest(new { error = "Invalid or missing x-session-id header." });
    }

    if (session.ExpiredAt < DateTime.UtcNow)
    {
        session.IsValid = false;
        return Results.Json(
            new { error = "Session expired.", expiredAt = session.ExpiredAt },
            statusCode: 440
        );
    }

    if (!ctx.Request.Headers.TryGetValue("x-hash", out var clientHash) ||
        string.IsNullOrWhiteSpace(clientHash))
    {
        return Results.BadRequest(new { error = "Missing x-hash header." });
    }

    var plainText = aesService.Decrypt(session.AesKey, req.EncryptedMessage);

    if (!hashService.VerifyHash(plainText, clientHash.ToString()))
    {
        return Results.BadRequest(new { error = "Data integrity check failed. Hash mismatch." });
    }

    var responseText = $"{plainText}. Received (UTC): {DateTime.UtcNow:yyyy-MM-dd HH:mm:ss}";
    var encryptedResponse = aesService.Encrypt(session.AesKey, responseText);

    return Results.Ok(new
    {
        encryptedMessage = encryptedResponse,
        hash = hashService.ComputeHash(responseText)
    });
});


app.MapGet("/api/sessions", () =>
{
    var now = DateTime.UtcNow;
    var result = sessionsStorage.Values.Select(s =>
    {
        if (s.ExpiredAt < now) s.IsValid = false;
        return new
        {
            sessionId = s.SessionId,
            isValid = s.IsValid,
            expiredAtUtc = s.ExpiredAt
        };
    });

    return Results.Ok(result);
});

app.Run();

public class Session
{
    public string SessionId { get; set; } = string.Empty;
    public Crypto.Shared.AesKey AesKey { get; set; } = new();
    public DateTime ExpiredAt { get; set; }
    public bool IsValid { get; set; } = true;
}

public record SessionInitRequest(string EncryptedPayload);
public record SessionPayload(string SessionId, Crypto.Shared.AesKey AesKey);
public record EncryptedMessageRequest(string EncryptedMessage);