using System.Globalization;
using System.Security.Cryptography;
using Cw.Contracts.Responses;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Cw.Server.Auth;

internal sealed class JwtTokens
{
    private const string Issuer = "Cw.Server";
    private const string Audience = "Cw.Files";
    private const string Algorithm = SecurityAlgorithms.HmacSha256;
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(60);

    private readonly SymmetricSecurityKey _key;
    private readonly JsonWebTokenHandler _handler = new();

    public JwtTokens(string? signingKey)
    {
        var keyBytes = string.IsNullOrEmpty(signingKey)
            ? RandomNumberGenerator.GetBytes(32)
            : Convert.FromBase64String(signingKey);

        if (keyBytes.Length < 32)
        {
            throw new InvalidOperationException("Jwt:SigningKey должен содержать не менее 32 байт в Base64.");
        }

        _key = new SymmetricSecurityKey(keyBytes);
    }

    public TokenValidationParameters CreateValidationParameters() => new()
    {
        ValidateIssuerSigningKey = true,
        IssuerSigningKey = _key,
        ValidAlgorithms = [Algorithm],
        ValidateIssuer = true,
        ValidIssuer = Issuer,
        ValidateAudience = true,
        ValidAudience = Audience,
        ValidateLifetime = true,
        ClockSkew = TimeSpan.Zero
    };

    public LoginResponse Issue(long userId, string login)
    {
        var now = DateTimeOffset.UtcNow;
        var expiresAt = DateTimeOffset.FromUnixTimeSeconds((now + Lifetime).ToUnixTimeSeconds());
        var accessToken = _handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Audience = Audience,
            IssuedAt = now.UtcDateTime,
            NotBefore = now.UtcDateTime,
            Expires = expiresAt.UtcDateTime,
            Claims = new Dictionary<string, object>
            {
                [JwtRegisteredClaimNames.Sub] = userId.ToString(CultureInfo.InvariantCulture)
            },
            SigningCredentials = new SigningCredentials(_key, Algorithm)
        });

        return new LoginResponse(login, accessToken, expiresAt);
    }
}
