using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Cw.Client;
using Cw.Contracts.Responses;

Console.InputEncoding = Encoding.UTF8;
Console.OutputEncoding = Encoding.UTF8;

var serverAddress = args.FirstOrDefault() ?? "http://127.0.0.1:5080";
if (!Uri.TryCreate(serverAddress, UriKind.Absolute, out var serverUri) ||
    (serverUri.Scheme != Uri.UriSchemeHttp && serverUri.Scheme != Uri.UriSchemeHttps))
{
    Console.Error.WriteLine("Укажите URL сервера, например http://127.0.0.1:5080.");
    return 1;
}

using var httpClient = new HttpClient { BaseAddress = serverUri, Timeout = TimeSpan.FromSeconds(15) };
var api = new ServerApiClient(httpClient);
string? activeLogin = null;

while (true)
{
    if (activeLogin is null)
    {
        Console.WriteLine("1 — Регистрация, 2 — Вход, 0 — Выход из приложения");
    }
    else
    {
        Console.WriteLine($"Аккаунт: {activeLogin}");
        Console.WriteLine("3 — Выйти из аккаунта, 0 — Выход из приложения");
    }

    Console.Write("> ");
    var action = Console.ReadLine()?.Trim();
    if (action is null or "0")
    {
        return 0;
    }

    if (activeLogin is not null)
    {
        if (action == "3")
        {
            activeLogin = null;
            Console.WriteLine("Вы вышли из аккаунта.");
        }
        else
        {
            Console.WriteLine("Выберите пункт меню.");
        }

        continue;
    }

    if (action is not ("1" or "2"))
    {
        Console.WriteLine("Выберите пункт меню.");
        continue;
    }

    Console.Write("Логин: ");
    var login = Console.ReadLine();
    if (login is null)
    {
        return 0;
    }

    Console.Write("Пароль: ");
    var password = ReadPassword();
    if (password is null)
    {
        return 0;
    }

    try
    {
        using var response = action == "1"
            ? await api.RegisterAsync(login, password)
            : await api.LoginAsync(login, password);

        Console.WriteLine($"HTTP {(int)response.StatusCode}");
        if (!response.IsSuccessStatusCode)
        {
            var error = response.Content.Headers.ContentType?.MediaType == "application/json"
                ? await response.Content.ReadFromJsonAsync<ErrorResponse>()
                : null;
            Console.WriteLine(error?.Message ?? "Сервер отклонил запрос.");
        }
        else if (action == "1")
        {
            Console.WriteLine("Пользователь зарегистрирован.");
        }
        else
        {
            var result = await response.Content.ReadFromJsonAsync<LoginResponse>();
            if (result is null || string.IsNullOrWhiteSpace(result.Login))
            {
                Console.WriteLine("Сервер не вернул логин.");
            }
            else
            {
                activeLogin = result.Login;
                Console.WriteLine($"Вы вошли как {activeLogin}.");
            }
        }
    }
    catch (HttpRequestException)
    {
        Console.Error.WriteLine("Не удалось выполнить запрос. Проверьте адрес и состояние сервера.");
    }
    catch (TaskCanceledException)
    {
        Console.Error.WriteLine("Истекло время ожидания ответа от сервера.");
    }
    catch (JsonException)
    {
        Console.Error.WriteLine("Сервер вернул ответ в неожиданном формате.");
    }

    Console.WriteLine();
}

static string? ReadPassword()
{
    if (Console.IsInputRedirected)
    {
        return Console.ReadLine();
    }

    var password = new StringBuilder();
    while (true)
    {
        var key = Console.ReadKey(intercept: true);
        switch (key.Key)
        {
            case ConsoleKey.Enter:
                Console.WriteLine();
                return password.ToString();
            case ConsoleKey.Backspace when password.Length > 0:
                password.Length--;
                break;
            default:
                if (!char.IsControl(key.KeyChar))
                {
                    password.Append(key.KeyChar);
                }
                break;
        }
    }
}
