using System.Net.Http.Headers;
using System.Net.Http.Json;
using Cw.Contracts.Requests;
using Cw.Contracts.Responses;

namespace Cw.Client;

internal sealed class ServerApiClient(HttpClient httpClient)
{
    private const int UploadBufferSize = 64 * 1024;

    public Task<HttpResponseMessage> RegisterAsync(string login, string password) =>
        httpClient.PostAsJsonAsync("/api/auth/register", new RegisterRequest(login, password));

    public Task<HttpResponseMessage> LoginAsync(string login, string password) =>
        httpClient.PostAsJsonAsync("/api/auth/login", new LoginRequest(login, password));
 
    public Task<HttpResponseMessage> ListFilesAsync(string token) =>
        SendAsync(HttpMethod.Get, "/api/files", token);

    public Task<HttpResponseMessage> DownloadFileAsync(string token, string path) =>
        SendAsync(HttpMethod.Get, $"/api/files/download?path={Uri.EscapeDataString(path)}", token);

    public Task<HttpResponseMessage> DeleteFileAsync(string token, string path) =>
        SendAsync(HttpMethod.Delete, $"/api/files?path={Uri.EscapeDataString(path)}", token);

    public async Task<HttpResponseMessage> UploadFileAsync(string token, string path, string localPath)
    {
        await using var file = new FileStream(localPath, FileMode.Open, FileAccess.Read, FileShare.Read,
            bufferSize: UploadBufferSize, FileOptions.Asynchronous | FileOptions.SequentialScan);
        using var form = new MultipartFormDataContent();
        form.Add(new StringContent(path), "path");
        form.Add(new StreamContent(file), "file", Path.GetFileName(localPath));

        return await SendAsync(HttpMethod.Post, "/api/files", token, form);
    }

    public static async Task<string> ReadErrorMessageAsync(HttpResponseMessage response)
    {
        var error = response.Content.Headers.ContentType?.MediaType == "application/json"
            ? await response.Content.ReadFromJsonAsync<ErrorResponse>()
            : null;
        return error?.Message ?? "Сервер отклонил запрос.";
    }

    private async Task<HttpResponseMessage> SendAsync(
        HttpMethod method, string uri, string token, HttpContent? content = null)
    {
        using var request = new HttpRequestMessage(method, uri);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Content = content;
        return await httpClient.SendAsync(request);
    }
}
