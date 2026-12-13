using System.Globalization;
using System.Net.Mime;
using System.Security.Claims;
using Cw.Contracts.Responses;
using Cw.Server.Data;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.JsonWebTokens;

namespace Cw.Server.Files;

internal static class FileEndpoints
{
    private const int MaxFileSize = 10 * 1024 * 1024;

    public static void MapFileEndpoints(this IEndpointRouteBuilder endpoints)
    {
        var files = endpoints.MapGroup("/api/files").WithTags("Files").RequireAuthorization();

        files.MapPost("", UploadAsync)
            .DisableAntiforgery()
            .WithMetadata(new RequestSizeLimitAttribute(MaxFileSize + 64 * 1024))
            .Produces<FileInfoDto>(StatusCodes.Status201Created)
            .Produces<ErrorResponse>(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ErrorResponse>(StatusCodes.Status409Conflict)
            .Produces(StatusCodes.Status413PayloadTooLarge);

        files.MapGet("", ListAsync)
            .Produces<List<FileInfoDto>>()
            .Produces(StatusCodes.Status401Unauthorized);

        files.MapGet("/download", DownloadAsync)
            .Produces<Stream>(contentType: MediaTypeNames.Application.Octet)
            .Produces<ErrorResponse>(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ErrorResponse>(StatusCodes.Status404NotFound);

        files.MapDelete("", DeleteAsync)
            .Produces(StatusCodes.Status204NoContent)
            .Produces<ErrorResponse>(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces<ErrorResponse>(StatusCodes.Status404NotFound);
    }

    private static async Task<IResult> UploadAsync(
        [FromForm] string path, IFormFile file, ClaimsPrincipal user, DbContext db,
        CancellationToken cancellationToken)
    {
        if (!IsValidPath(path))
        {
            return InvalidPath();
        }

        if (file.Length == 0)
        {
            return TypedResults.BadRequest(new ErrorResponse("empty_file", "Файл пуст."));
        }

        if (file.Length > MaxFileSize)
        {
            return TypedResults.StatusCode(StatusCodes.Status413PayloadTooLarge);
        }

        var encryptedData = new byte[(int)file.Length];
        using var stream = file.OpenReadStream();
        await stream.ReadExactlyAsync(encryptedData, cancellationToken);

        var result = await db.TryAddFileAsync(GetUserId(user), path, encryptedData, cancellationToken);
        if (result is null)
        {
            return TypedResults.Conflict(new ErrorResponse("file_exists", "Файл по этому пути уже существует."));
        }

        return TypedResults.Json(result, statusCode: StatusCodes.Status201Created);
    }

    private static async Task<IResult> ListAsync(
        ClaimsPrincipal user, DbContext db, CancellationToken cancellationToken) =>
        TypedResults.Ok(await db.ListFilesAsync(GetUserId(user), cancellationToken));

    private static async Task<IResult> DownloadAsync(
        [FromQuery] string path, ClaimsPrincipal user, DbContext db, CancellationToken cancellationToken)
    {
        if (!IsValidPath(path))
        {
            return InvalidPath();
        }

        var encryptedData = await db.FindFileContentAsync(GetUserId(user), path, cancellationToken);
        if (encryptedData is null)
        {
            return FileNotFound();
        }

        var fileName = path[(path.LastIndexOf('/') + 1)..];
        return TypedResults.File(encryptedData, MediaTypeNames.Application.Octet, fileDownloadName: fileName);
    }

    private static async Task<IResult> DeleteAsync(
        [FromQuery] string path, ClaimsPrincipal user, DbContext db, CancellationToken cancellationToken)
    {
        if (!IsValidPath(path))
        {
            return InvalidPath();
        }

        return await db.TryDeleteFileAsync(GetUserId(user), path, cancellationToken)
            ? TypedResults.NoContent()
            : FileNotFound();
    }

    private static bool IsValidPath(string path) =>
        path.Length is >= 2 and <= 1024 && path[0] == '/' && !path.Contains('\\') &&
        !path.Any(char.IsControl) && !path[1..].Split('/').Any(part => part is "" or "." or "..");

    private static BadRequest<ErrorResponse> InvalidPath() => TypedResults.BadRequest(
        new ErrorResponse("invalid_path", "Укажите путь в каталоге данных, например /docs/report.bin."));

    private static NotFound<ErrorResponse> FileNotFound() => TypedResults.NotFound(
        new ErrorResponse("file_not_found", "Файл по этому пути не найден."));

    private static long GetUserId(ClaimsPrincipal user) =>
        long.Parse(user.FindFirstValue(JwtRegisteredClaimNames.Sub)!, CultureInfo.InvariantCulture);
}
