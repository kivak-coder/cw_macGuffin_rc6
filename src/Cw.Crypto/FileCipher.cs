using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Cw.Crypto;

public static class FileCipher
{
    public const int KeySizeInBytes = 16;
    public const string FileExtension = ".cwenc";

    private const byte LegacyVersion = 1;
    private const byte Version = 2;
    private const int VersionOffset = 4;
    private const int AlgorithmOffset = 5;
    private const int ModeOffset = 6;
    private const int PaddingOffset = 7;
    private const int LengthOffset = 8;
    private const int NonceSize = 16;
    private const int LegacyHeaderSize = 6 + NonceSize;
    private const int HeaderSize = LengthOffset + sizeof(long) + NonceSize;
    private const int TagSize = 32;
    private const int BufferSize = 64 * 1024;
    private static ReadOnlySpan<byte> Magic => "CWCF"u8;

    public static async Task EncryptAsync(
        string inputPath, string outputPath, CipherAlgorithm algorithm, ReadOnlyMemory<byte> key,
        FileCipherMode mode = FileCipherMode.Cbc, PaddingMode padding = PaddingMode.PKCS7,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateKey(key.Span);
        ValidateModeAndPadding(mode, padding);
        await using var input = OpenInput(inputPath);
        var plaintextLength = input.Length;
        var header = new byte[HeaderSize];
        Magic.CopyTo(header);
        header[VersionOffset] = Version;
        header[AlgorithmOffset] = checked((byte)algorithm);
        header[ModeOffset] = (byte)mode;
        header[PaddingOffset] = (byte)padding;
        BinaryPrimitives.WriteInt64LittleEndian(header.AsSpan(LengthOffset), plaintextLength);
        RandomNumberGenerator.Fill(header.AsSpan(^NonceSize));

        var (cipher, authentication) = CreateCryptography(algorithm, key.Span, header);
        using (authentication)
        {
            authentication.AppendData(header);
            await WriteAtomicallyAsync(outputPath, async output =>
            {
                await output.WriteAsync(header, cancellationToken);
                var transform = await CreateEncryptorAsync(cipher, mode, header.AsMemory(^NonceSize), output,
                    authentication, cancellationToken);
                await EncryptBlocksAsync(input, output, cipher.BlockSize, plaintextLength, padding, transform,
                    authentication, cancellationToken);
                await output.WriteAsync(authentication.GetHashAndReset(), cancellationToken);
            }, cancellationToken);
        }
    }

    public static async Task<CipherAlgorithm> DecryptAsync(
        string inputPath, string outputPath, ReadOnlyMemory<byte> key, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateKey(key.Span);
        await using var input = OpenInput(inputPath);
        var header = await ReadHeaderAsync(input, cancellationToken);
        var legacy = header[VersionOffset] == LegacyVersion;
        var algorithm = (CipherAlgorithm)header[AlgorithmOffset];
        var mode = legacy ? FileCipherMode.Cbc : (FileCipherMode)header[ModeOffset];
        var padding = legacy ? PaddingMode.PKCS7 : (PaddingMode)header[PaddingOffset];
        ValidateModeAndPadding(mode, padding);
        var plaintextLength = legacy ? (long?)null : BinaryPrimitives.ReadInt64LittleEndian(header.AsSpan(LengthOffset));
        var (cipher, authentication) = CreateCryptography(algorithm, key.Span, header);
        using (authentication)
        {
            var payloadLength = input.Length - header.Length - TagSize;
            var ciphertextLength = payloadLength - (mode == FileCipherMode.RandomDelta ? cipher.BlockSize : 0);
            if (ciphertextLength < 0 || ciphertextLength % cipher.BlockSize != 0 ||
                (legacy && ciphertextLength == 0) ||
                (plaintextLength is long length && (length < 0 || length > ciphertextLength ||
                    ciphertextLength - length != GetPaddingCount(length, cipher.BlockSize, padding))))
            {
                throw new InvalidDataException("Зашифрованный файл повреждён или неполон.");
            }

            authentication.AppendData(header);
            await VerifyAuthenticationAsync(input, payloadLength, authentication, cancellationToken);
            input.Position = header.Length;

            authentication.AppendData(header);
            await WriteAtomicallyAsync(outputPath, async output =>
            {
                var transform = await CreateDecryptorAsync(cipher, mode, header.AsMemory(^NonceSize), input,
                    authentication, cancellationToken);
                await DecryptBlocksAsync(input, output, cipher.BlockSize, ciphertextLength, plaintextLength,
                    padding, transform, authentication, cancellationToken);
            }, cancellationToken);
        }

        return algorithm;
    }

    private static async Task<byte[]> ReadHeaderAsync(Stream input, CancellationToken cancellationToken)
    {
        var prefix = new byte[AlgorithmOffset + 1];
        if (await input.ReadAtLeastAsync(prefix, prefix.Length, false, cancellationToken) != prefix.Length ||
            !prefix.AsSpan(0, Magic.Length).SequenceEqual(Magic) || prefix[VersionOffset] is not (LegacyVersion or Version))
        {
            throw new InvalidDataException("Файл имеет неизвестный формат или версию шифрования.");
        }

        var header = new byte[prefix[VersionOffset] == LegacyVersion ? LegacyHeaderSize : HeaderSize];
        prefix.AsSpan().CopyTo(header);
        await input.ReadExactlyAsync(header.AsMemory(prefix.Length), cancellationToken);
        return header;
    }

    private static async Task<BlockModeTransform> CreateEncryptorAsync(IBlockCipher cipher, FileCipherMode mode,
        ReadOnlyMemory<byte> nonce, Stream output, IncrementalHash authentication, CancellationToken cancellationToken)
    {
        if (mode != FileCipherMode.RandomDelta)
        {
            return new BlockModeTransform(cipher, mode, nonce.Span[..cipher.BlockSize]);
        }

        var initial = new byte[cipher.BlockSize];
        var encryptedInitial = new byte[cipher.BlockSize];
        RandomNumberGenerator.Fill(initial);
        // An odd delta visits every counter value before wrapping around.
        initial[^1] |= 1;
        cipher.EncryptBlock(initial, encryptedInitial);
        authentication.AppendData(encryptedInitial);
        await output.WriteAsync(encryptedInitial, cancellationToken);
        return new BlockModeTransform(cipher, mode, initial);
    }

    private static async Task<BlockModeTransform> CreateDecryptorAsync(IBlockCipher cipher, FileCipherMode mode,
        ReadOnlyMemory<byte> nonce, Stream input, IncrementalHash authentication, CancellationToken cancellationToken)
    {
        if (mode != FileCipherMode.RandomDelta)
        {
            return new BlockModeTransform(cipher, mode, nonce.Span[..cipher.BlockSize]);
        }

        var encryptedInitial = new byte[cipher.BlockSize];
        await input.ReadExactlyAsync(encryptedInitial, cancellationToken);
        Span<byte> initial = stackalloc byte[cipher.BlockSize];
        authentication.AppendData(encryptedInitial);
        cipher.DecryptBlock(encryptedInitial, initial);
        return new BlockModeTransform(cipher, mode, initial);
    }

    private static async Task EncryptBlocksAsync(Stream input, Stream output, int blockSize, long plaintextLength,
        PaddingMode padding, BlockModeTransform transform, IncrementalHash authentication,
        CancellationToken cancellationToken)
    {
        var buffer = new byte[BufferSize];
        var transformed = new byte[BufferSize];
        var lastBlockLength = (int)(plaintextLength % blockSize);
        await TransformFullBlocksAsync(input, output, buffer, transformed, blockSize, plaintextLength - lastBlockLength,
            transform, authentication, false, cancellationToken);

        if (GetPaddingCount(plaintextLength, blockSize, padding) != 0)
        {
            await input.ReadExactlyAsync(buffer.AsMemory(0, lastBlockLength), cancellationToken);
            ApplyPadding(buffer.AsSpan(lastBlockLength, blockSize - lastBlockLength), padding);
            transform.Transform(buffer.AsSpan(0, blockSize), transformed.AsSpan(0, blockSize), decrypt: false);
            authentication.AppendData(transformed.AsSpan(0, blockSize));
            await output.WriteAsync(transformed.AsMemory(0, blockSize), cancellationToken);
        }

        if (await input.ReadAsync(buffer.AsMemory(0, 1), cancellationToken) != 0)
        {
            throw new IOException("Исходный файл изменился во время шифрования.");
        }
    }

    private static async Task DecryptBlocksAsync(Stream input, Stream output, int blockSize, long ciphertextLength,
        long? plaintextLength, PaddingMode padding, BlockModeTransform transform, IncrementalHash authentication,
        CancellationToken cancellationToken)
    {
        if (ciphertextLength == 0)
        {
            await VerifyTagAsync(input, authentication, cancellationToken);
            return;
        }

        var buffer = new byte[BufferSize];
        var transformed = new byte[BufferSize];
        await TransformFullBlocksAsync(input, output, buffer, transformed, blockSize, ciphertextLength - blockSize,
            transform, authentication, true, cancellationToken);

        await input.ReadExactlyAsync(buffer.AsMemory(0, blockSize), cancellationToken);
        authentication.AppendData(buffer.AsSpan(0, blockSize));
        await VerifyTagAsync(input, authentication, cancellationToken);
        transform.Transform(buffer.AsSpan(0, blockSize), transformed.AsSpan(0, blockSize), decrypt: true);
        var paddingLength = plaintextLength is long length ? (int)(ciphertextLength - length) : transformed[blockSize - 1];
        ValidatePadding(transformed.AsSpan(0, blockSize), paddingLength, padding);
        await output.WriteAsync(transformed.AsMemory(0, blockSize - paddingLength), cancellationToken);
    }

    private static async Task TransformFullBlocksAsync(Stream input, Stream output, byte[] buffer,
        byte[] transformed, int blockSize, long remaining, BlockModeTransform transform, IncrementalHash authentication,
        bool decrypt, CancellationToken cancellationToken)
    {
        while (remaining > 0)
        {
            var chunkSize = (int)Math.Min(buffer.Length, remaining);
            await input.ReadExactlyAsync(buffer.AsMemory(0, chunkSize), cancellationToken);

            for (var offset = 0; offset < chunkSize; offset += blockSize)
            {
                transform.Transform(buffer.AsSpan(offset, blockSize), transformed.AsSpan(offset, blockSize), decrypt);
            }

            authentication.AppendData((decrypt ? buffer : transformed).AsSpan(0, chunkSize));
            await output.WriteAsync(transformed.AsMemory(0, chunkSize), cancellationToken);
            remaining -= chunkSize;
        }
    }

    private static async Task VerifyAuthenticationAsync(Stream input, long ciphertextLength,
        IncrementalHash authentication, CancellationToken cancellationToken)
    {
        var buffer = new byte[BufferSize];
        while (ciphertextLength > 0)
        {
            var chunkSize = (int)Math.Min(buffer.Length, ciphertextLength);
            await input.ReadExactlyAsync(buffer.AsMemory(0, chunkSize), cancellationToken);
            authentication.AppendData(buffer.AsSpan(0, chunkSize));
            ciphertextLength -= chunkSize;
        }

        await VerifyTagAsync(input, authentication, cancellationToken);
    }

    private static async Task VerifyTagAsync(Stream input, IncrementalHash authentication, CancellationToken cancellationToken)
    {
        var storedTag = new byte[TagSize];
        await input.ReadExactlyAsync(storedTag, cancellationToken);
        if (!CryptographicOperations.FixedTimeEquals(storedTag, authentication.GetHashAndReset()))
        {
            throw new CryptographicException("Неверный ключ или зашифрованный файл повреждён.");
        }
    }

    private static (IBlockCipher Cipher, IncrementalHash Authentication) CreateCryptography(
        CipherAlgorithm algorithm, ReadOnlySpan<byte> key, ReadOnlySpan<byte> header)
    {
        Span<byte> derivedKeys = stackalloc byte[KeySizeInBytes + TagSize];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, key, derivedKeys, header[^NonceSize..], header[..^NonceSize]);
        try
        {
            IBlockCipher cipher = algorithm switch
            {
                CipherAlgorithm.MacGuffin => new MacGuffinCipher(derivedKeys[..KeySizeInBytes]),
                CipherAlgorithm.RC6 => new RC6Cipher(derivedKeys[..KeySizeInBytes]),
                _ => throw new InvalidDataException("Неизвестный алгоритм шифрования.")
            };
            return (cipher, IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, derivedKeys[KeySizeInBytes..]));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(derivedKeys);
        }
    }

    private static int GetPaddingCount(long length, int blockSize, PaddingMode padding)
    {
        var remaining = (int)(length % blockSize);
        return remaining == 0 && padding == PaddingMode.Zeros ? 0 : blockSize - remaining;
    }

    private static void ApplyPadding(Span<byte> bytes, PaddingMode padding)
    {
        switch (padding)
        {
            case PaddingMode.Zeros:
                bytes.Clear();
                break;
            case PaddingMode.PKCS7:
                bytes.Fill((byte)bytes.Length);
                break;
            case PaddingMode.ANSIX923:
                bytes[..^1].Clear();
                bytes[^1] = (byte)bytes.Length;
                break;
            case PaddingMode.ISO10126:
                RandomNumberGenerator.Fill(bytes[..^1]);
                bytes[^1] = (byte)bytes.Length;
                break;
        }
    }

    private static void ValidatePadding(ReadOnlySpan<byte> block, int count, PaddingMode padding)
    {
        if (count < 0 || count > block.Length)
        {
            throw new InvalidDataException("Неверная длина набивки.");
        }

        var bytes = block[^count..];
        var valid = padding switch
        {
            PaddingMode.Zeros => !bytes.ContainsAnyExcept((byte)0),
            PaddingMode.PKCS7 => count != 0 && !bytes.ContainsAnyExcept((byte)count),
            PaddingMode.ANSIX923 => count != 0 && bytes[^1] == count && !bytes[..^1].ContainsAnyExcept((byte)0),
            PaddingMode.ISO10126 => count != 0 && bytes[^1] == count,
            _ => false
        };
        if (!valid)
        {
            throw new InvalidDataException("Неверная набивка последнего блока.");
        }
    }

    private static void ValidateModeAndPadding(FileCipherMode mode, PaddingMode padding)
    {
        if (!Enum.IsDefined(mode) ||
            padding is not (PaddingMode.Zeros or PaddingMode.PKCS7 or PaddingMode.ANSIX923 or PaddingMode.ISO10126))
        {
            throw new InvalidDataException("Неизвестный режим шифрования или набивки.");
        }
    }

    private static void ValidateKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != KeySizeInBytes)
        {
            throw new ArgumentException("Ключ для шифрования файлов должен содержать 16 байт.", nameof(key));
        }
    }

    private static FileStream OpenInput(string path) => new(path, FileMode.Open, FileAccess.Read, FileShare.Read,
        BufferSize, FileOptions.Asynchronous | FileOptions.SequentialScan);

    private static async Task WriteAtomicallyAsync(
        string destination, Func<Stream, Task> write, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var target = Path.GetFullPath(destination);
        var directory = Path.GetDirectoryName(target)
            ?? throw new IOException("Укажите имя выходного файла.");
        Directory.CreateDirectory(directory);
        var temporaryPath = Path.Combine(directory, Path.GetRandomFileName());
        var output = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None,
            BufferSize, FileOptions.Asynchronous);

        try
        {
            await using (output)
            {
                await write(output);
                await output.FlushAsync(cancellationToken);
            }

            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporaryPath, target);
        }
        finally
        {
            File.Delete(temporaryPath);
        }
    }
}
