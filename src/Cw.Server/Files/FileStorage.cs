using System.Globalization;

namespace Cw.Server.Files;

internal sealed class FileStorage(string rootPath, ILogger<FileStorage> logger)
{
    public void Initialize() => Directory.CreateDirectory(rootPath);

    public async Task WriteAsync(
        long userId, long id, Stream content, long sizeBytes, CancellationToken cancellationToken,
        bool overwrite = false)
    {
        var directory = Directory.CreateDirectory(GetUserDirectory(userId)).FullName;
        var temporaryPath = Path.Combine(directory, Path.GetRandomFileName());
        var output = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None,
            bufferSize: 64 * 1024, FileOptions.Asynchronous);

        try
        {
            await using (output)
            {
                await content.CopyToAsync(output, cancellationToken);
                if (output.Length != sizeBytes)
                {
                    throw new IOException("Размер записанного файла не совпадает с метаданными.");
                }

                output.Flush(flushToDisk: true);
            }

            File.Move(temporaryPath, GetPath(userId, id), overwrite);
        }
        finally
        {
            DeletePath(temporaryPath);
        }
    }

    public Stream? TryOpenRead(long userId, long id) =>
        TryOpen(GetPath(userId, id)) ?? TryOpen(GetDeletionPath(userId, id));

    public void StageDeletion(long userId, long id)
    {
        try
        {
            File.Move(GetPath(userId, id), GetDeletionPath(userId, id));
        }
        catch (IOException exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            // A previous attempt may already have staged the file.
        }
    }

    public void CompleteDeletion(long? userId, long id) => DeletePath(GetDeletionPath(userId, id));

    public void RestoreStagedFile(long? userId, long id) =>
        File.Move(GetDeletionPath(userId, id), GetPath(userId, id));

    public bool HasFlatFiles() => Directory.EnumerateFiles(rootPath, "*.bin").Any();

    public void MoveFlatFile(long userId, long id)
    {
        var source = GetPath(null, id);
        if (File.Exists(source))
        {
            Directory.CreateDirectory(GetUserDirectory(userId));
            File.Move(source, GetPath(userId, id));
        }
    }

    public IEnumerable<(long? UserId, long Id)> GetStagedDeletions()
    {
        foreach (var id in GetStagedFileIds(rootPath))
        {
            yield return (null, id);
        }

        foreach (var directory in Directory.EnumerateDirectories(rootPath))
        {
            if (long.TryParse(Path.GetFileName(directory), NumberStyles.None,
                CultureInfo.InvariantCulture, out var userId))
            {
                foreach (var id in GetStagedFileIds(directory))
                {
                    yield return (userId, id);
                }
            }
        }
    }

    private static IEnumerable<long> GetStagedFileIds(string directory)
    {
        foreach (var path in Directory.EnumerateFiles(directory, "*.deleting"))
        {
            if (long.TryParse(Path.GetFileNameWithoutExtension(path), NumberStyles.None,
                CultureInfo.InvariantCulture, out var id))
            {
                yield return id;
            }
        }
    }

    private static FileStream? TryOpen(string path)
    {
        try
        {
            return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete,
                bufferSize: 64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
        }
        catch (IOException exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
    }

    private string GetUserDirectory(long? userId) => userId is long id
        ? Path.Combine(rootPath, id.ToString(CultureInfo.InvariantCulture))
        : rootPath;

    private string GetPath(long? userId, long id) =>
        Path.Combine(GetUserDirectory(userId), id.ToString(CultureInfo.InvariantCulture) + ".bin");

    private string GetDeletionPath(long? userId, long id) => Path.ChangeExtension(GetPath(userId, id), ".deleting");

    private void DeletePath(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning(exception, "Не удалось удалить файл хранилища {FileName}.", Path.GetFileName(path));
        }
    }
}
