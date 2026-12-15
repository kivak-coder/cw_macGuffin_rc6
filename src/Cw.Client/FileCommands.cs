using System.Net;
using System.Net.Http.Json;
using Cw.Contracts.Responses;

namespace Cw.Client;

internal sealed class FileCommands(ServerApiClient api)
{
    public async Task<HttpStatusCode?> ExecuteAsync(string action, string token)
    {
        if (action == "4")
        {
            using var response = await api.ListFilesAsync(token);
            if (await PrintResponseAsync(response))
            {
                var files = await response.Content.ReadFromJsonAsync<List<FileInfoDto>>();
                if (files is null || files.Count == 0)
                {
                    Console.WriteLine("Список файлов пуст.");
                }
                else
                {
                    foreach (var file in files)
                    {
                        Console.WriteLine($"{file.Path} ({file.SizeBytes} байт)");
                    }
                }
            }

            return response.StatusCode;
        }

        Console.Write("Путь файла на сервере (например, /docs/report.bin): ");
        var path = Console.ReadLine();
        if (string.IsNullOrWhiteSpace(path))
        {
            Console.WriteLine("Укажите путь файла.");
            return null;
        }

        if (action == "7")
        {
            using var response = await api.DeleteFileAsync(token, path);
            if (await PrintResponseAsync(response))
            {
                Console.WriteLine("Файл удалён.");
            }

            return response.StatusCode;
        }

        Console.Write(action == "5" ? "Путь к зашифрованному файлу на компьютере: " : "Куда сохранить файл (полный путь с именем): ");
        var localPath = Console.ReadLine()?.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(localPath))
        {
            Console.WriteLine("Укажите путь на компьютере.");
            return null;
        }

        if (action == "5")
        {
            using var response = await api.UploadFileAsync(token, path, localPath);
            if (await PrintResponseAsync(response))
            {
                Console.WriteLine("Файл загружен.");
            }

            return response.StatusCode;
        }

        using var download = await api.DownloadFileAsync(token, path);
        if (await PrintResponseAsync(download))
        {
            await SaveFileAsync(download.Content, localPath);
            Console.WriteLine("Файл сохранён.");
        }

        return download.StatusCode;
    }

    private static async Task<bool> PrintResponseAsync(HttpResponseMessage response)
    {
        Console.WriteLine($"HTTP {(int)response.StatusCode}");
        if (!response.IsSuccessStatusCode && response.StatusCode != HttpStatusCode.Unauthorized)
        {
            Console.WriteLine(await ServerApiClient.ReadErrorMessageAsync(response));
        }

        return response.IsSuccessStatusCode;
    }

    private static async Task SaveFileAsync(HttpContent content, string localPath)
    {
        var destination = Path.GetFullPath(localPath);
        var directory = Path.GetDirectoryName(destination)
            ?? throw new IOException("Укажите имя файла в существующей папке.");
        var temporaryPath = Path.Combine(directory, Path.GetRandomFileName());
        var output = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None,
            bufferSize: 64 * 1024, FileOptions.Asynchronous);

        try
        {
            await using (output)
            {
                await content.CopyToAsync(output);
            }

            File.Move(temporaryPath, destination);
        }
        finally
        {
            File.Delete(temporaryPath);
        }
    }
}
