using System.Buffers;
using System.Security.Cryptography;
using Cw.Crypto;

namespace Cw.Client;

internal static class FileCryptoCommands
{
    public static async Task ExecuteAsync(bool encrypt, Func<string?> readSecret)
    {
        Console.Write(encrypt ? "Путь к исходному файлу: " : "Путь к зашифрованному файлу: ");
        var inputPath = Console.ReadLine()?.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(inputPath))
        {
            Console.WriteLine("Укажите путь к файлу.");
            return;
        }

        CipherAlgorithm? algorithm = null;
        var mode = FileCipherMode.Cbc;
        var padding = PaddingMode.PKCS7;
        if (encrypt)
        {
            Console.Write("Алгоритм (1 — MacGuffin, 2 — RC6): ");
            algorithm = Console.ReadLine()?.Trim() switch
            {
                "1" => CipherAlgorithm.MacGuffin,
                "2" => CipherAlgorithm.RC6,
                _ => null
            };
            if (algorithm is null)
            {
                Console.WriteLine("Выберите MacGuffin или RC6.");
                return;
            }

            Console.WriteLine("Режим: 1 — ECB, 2 — CBC, 3 — PCBC, 4 — CFB, 5 — OFB, 6 — CTR, 7 — Random Delta");
            Console.Write("> ");
            if (!Enum.TryParse(Console.ReadLine()?.Trim(), ignoreCase: true, out mode) || !Enum.IsDefined(mode))
            {
                Console.WriteLine("Выберите режим шифрования.");
                return;
            }

            Console.WriteLine("Набивка: 1 — Zeros, 2 — PKCS#7, 3 — ANSI X9.23, 4 — ISO 10126");
            Console.Write("> ");
            padding = Console.ReadLine()?.Trim() switch
            {
                "1" => PaddingMode.Zeros,
                "2" => PaddingMode.PKCS7,
                "3" => PaddingMode.ANSIX923,
                "4" => PaddingMode.ISO10126,
                _ => PaddingMode.None
            };
            if (padding == PaddingMode.None)
            {
                Console.WriteLine("Выберите способ набивки.");
                return;
            }
        }

        Console.Write("Ключ (32 шестнадцатеричных символа): ");
        var keyText = readSecret()?.Trim();
        if (keyText is null)
        {
            return;
        }

        var key = new byte[FileCipher.KeySizeInBytes];
        try
        {
            if (keyText.Length != key.Length * 2 ||
                Convert.FromHexString(keyText.AsSpan(), key, out _, out _) != OperationStatus.Done)
            {
                Console.WriteLine("Ключ должен состоять из 32 шестнадцатеричных символов (0–9, A–F).");
                return;
            }

            var fileName = Path.GetFileName(inputPath);
            if (algorithm is { } selected)
            {
                var destination = Path.GetFullPath(Path.Combine("encrypted", fileName + FileCipher.FileExtension));
                await FileCipher.EncryptAsync(inputPath, destination, selected, key, mode, padding);
                Console.WriteLine($"Файл зашифрован ({selected}): {destination}");
            }
            else
            {
                if (fileName.Length > FileCipher.FileExtension.Length &&
                    fileName.EndsWith(FileCipher.FileExtension, StringComparison.OrdinalIgnoreCase))
                {
                    fileName = fileName[..^FileCipher.FileExtension.Length];
                }

                var destination = Path.GetFullPath(Path.Combine("decrypted", fileName));
                var detected = await FileCipher.DecryptAsync(inputPath, destination, key);
                Console.WriteLine($"Файл расшифрован ({detected}): {destination}");
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }
}
