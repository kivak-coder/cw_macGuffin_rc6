namespace Cw.Contracts.Responses;

public sealed record LoginResponse(string Login, string AccessToken, DateTimeOffset ExpiresAtUtc);
