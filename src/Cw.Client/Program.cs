using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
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
var fileCommands = new FileCommands(api);
LoginResponse? activeSession = null;

while (true)
{
    if (activeSession is null)
    {
        Console.WriteLine("1 — Регистрация, 2 — Вход, 0 — Выход из приложения");
    }
    else
    {
        Console.WriteLine($"Аккаунт: {activeSession.Login}");
        Console.WriteLine("4 — Список файлов, 5 — Загрузить, 6 — Скачать, 7 — Удалить");
        Console.WriteLine("3 — Выйти из аккаунта, 0 — Выход из приложения");
    }

    Console.WriteLine("8 — Зашифровать локальный файл, 9 — Расшифровать локальный файл");
    Console.Write("> ");
    var action = Console.ReadLine()?.Trim();
    if (action is null or "0")
    {
        return 0;
    }

    try
    {
        if (action is "8" or "9")
        {
            await FileCryptoCommands.ExecuteAsync(action == "8", ReadSecret);
            continue;
        }

        if (activeSession is not null)
        {
            if (action == "3")
            {
                activeSession = null;
                Console.WriteLine("Вы вышли из аккаунта.");
            }
            else if (action is "4" or "5" or "6" or "7")
            {
                if (await fileCommands.ExecuteAsync(action, activeSession.AccessToken) == HttpStatusCode.Unauthorized)
                {
                    activeSession = null;
                    Console.WriteLine("Сеанс завершён. Войдите снова.");
                }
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
        var password = ReadSecret();
        if (password is null)
        {
            return 0;
        }

        using var response = action == "1"
            ? await api.RegisterAsync(login, password)
            : await api.LoginAsync(login, password);

        Console.WriteLine($"HTTP {(int)response.StatusCode}");
        if (!response.IsSuccessStatusCode)
        {
            Console.WriteLine(await ServerApiClient.ReadErrorMessageAsync(response));
        }
        else if (action == "1")
        {
            Console.WriteLine("Пользователь зарегистрирован.");
        }
        else
        {
            var result = await response.Content.ReadFromJsonAsync<LoginResponse>();
            if (result is null || string.IsNullOrWhiteSpace(result.Login) || string.IsNullOrWhiteSpace(result.AccessToken))
            {
                Console.WriteLine("Сервер не вернул логин или токен.");
            }
            else
            {
                activeSession = result;
                Console.WriteLine($"Вы вошли как {activeSession.Login}.");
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
    catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException
        or InvalidDataException or CryptographicException)
    {
        Console.Error.WriteLine($"Не удалось обработать файл. {error.Message}");
    }

    Console.WriteLine();
}

static string? ReadSecret()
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
