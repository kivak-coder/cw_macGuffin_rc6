using System.Net.Http.Json;
using Cw.Contracts.Requests;

namespace Cw.Client;

internal sealed class ServerApiClient(HttpClient httpClient)
{
    public Task<HttpResponseMessage> RegisterAsync(string login, string password) =>
        httpClient.PostAsJsonAsync("/api/auth/register", new RegisterRequest(login, password));

    public Task<HttpResponseMessage> LoginAsync(string login, string password) =>
        httpClient.PostAsJsonAsync("/api/auth/login", new LoginRequest(login, password));
}
