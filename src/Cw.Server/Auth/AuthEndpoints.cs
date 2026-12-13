using Cw.Contracts.Requests;
using Cw.Contracts.Responses;
using Cw.Server.Data;
using Microsoft.AspNetCore.Identity;

namespace Cw.Server.Auth;

internal static class AuthEndpoints
{
    public static void MapAuthEndpoints(this IEndpointRouteBuilder endpoints)
    {
        var auth = endpoints.MapGroup("/api/auth").WithTags("Auth");

        auth.MapPost("/register", RegisterAsync)
            .Produces(StatusCodes.Status201Created)
            .Produces<ErrorResponse>(StatusCodes.Status400BadRequest)
            .Produces<ErrorResponse>(StatusCodes.Status409Conflict);

        auth.MapPost("/login", LoginAsync)
            .Produces<LoginResponse>(StatusCodes.Status200OK)
            .Produces<ErrorResponse>(StatusCodes.Status400BadRequest)
            .Produces<ErrorResponse>(StatusCodes.Status401Unauthorized);
    }

    private static async Task<IResult> RegisterAsync(
        RegisterRequest request, DbContext db, IPasswordHasher<string> hasher,
        CancellationToken cancellationToken)
    {
        var login = request.Login?.Trim() ?? string.Empty;
        if (ValidateCredentials(login, request.Password) is { } error)
        {
            return TypedResults.BadRequest(error);
        }

        var passwordHash = hasher.HashPassword(login, request.Password);
        if (!await db.TryAddUserAsync(login, passwordHash, cancellationToken))
        {
            return TypedResults.Conflict(new ErrorResponse("login_taken", "Логин уже занят."));
        }

        return TypedResults.StatusCode(StatusCodes.Status201Created);
    }

    private static async Task<IResult> LoginAsync(
        LoginRequest request, DbContext db, IPasswordHasher<string> hasher,
        JwtTokens tokens,
        CancellationToken cancellationToken)
    {
        var login = request.Login?.Trim() ?? string.Empty;
        if (ValidateCredentials(login, request.Password) is { } error)
        {
            return TypedResults.BadRequest(error);
        }

        var account = await db.FindUserAsync(login, cancellationToken);
        if (account is not { } user ||
            hasher.VerifyHashedPassword(login, user.PasswordHash, request.Password) == PasswordVerificationResult.Failed)
        {
            return TypedResults.Json(
                new ErrorResponse("invalid_credentials", "Неверный логин или пароль."),
                statusCode: StatusCodes.Status401Unauthorized);
        }

        return TypedResults.Ok(tokens.Issue(user.Id, login));
    }

    private static ErrorResponse? ValidateCredentials(string login, string? password)
    {
        if (login.Length is < 1 or > 64 || login.Any(char.IsControl))
        {
            return new ErrorResponse("invalid_login", "Логин должен содержать от 1 до 64 символов без управляющих символов.");
        }

        if (string.IsNullOrWhiteSpace(password) || password.Length > 256)
        {
            return new ErrorResponse("invalid_password", "Введите пароль длиной до 256 символов.");
        }

        return null;
    }
}
