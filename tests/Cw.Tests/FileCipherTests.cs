using System.Security.Cryptography;
using Cw.Crypto;
using Xunit;

namespace Cw.Tests;

public sealed class FileCipherTests : IDisposable
{
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("cw-file-cipher-");
    private readonly byte[] _key = RandomNumberGenerator.GetBytes(FileCipher.KeySizeInBytes);

    public static IEnumerable<object[]> FileOptions()
    {
        foreach (var algorithm in Enum.GetValues<CipherAlgorithm>())
        foreach (var mode in Enum.GetValues<FileCipherMode>())
        foreach (var padding in new[] { PaddingMode.Zeros, PaddingMode.PKCS7, PaddingMode.ANSIX923, PaddingMode.ISO10126 })
        {
            yield return [algorithm, mode, padding];
        }
    }

    [Theory]
    [MemberData(nameof(FileOptions))]
    public async Task RestoresEmptyAlignedAndUnalignedFilesWithTrailingZeros(
        CipherAlgorithm algorithm, FileCipherMode mode, PaddingMode padding)
    {
        var input = InDirectory("test.bin");
        var encrypted = InDirectory("test.cwenc");
        var decrypted = InDirectory("restored.bin");
        var blockSize = algorithm == CipherAlgorithm.MacGuffin ? 8 : 16;

        foreach (var length in new[] { 0, blockSize, 2 * blockSize + 3 })
        {
            var data = RandomNumberGenerator.GetBytes(length);
            data.AsSpan(Math.Max(0, length - 3)).Clear();
            await File.WriteAllBytesAsync(input, data);

            await FileCipher.EncryptAsync(input, encrypted, algorithm, _key, mode, padding);
            Assert.Equal(algorithm, await FileCipher.DecryptAsync(encrypted, decrypted, _key));
            Assert.Equal(data, await File.ReadAllBytesAsync(decrypted));
            File.Delete(encrypted);
            File.Delete(decrypted);
        }
    }

    [Fact]
    public async Task DecryptsAFileProducedByVersionOne()
    {
        var encrypted = InDirectory("version1.cwenc");
        var decrypted = InDirectory("restored.bin");
        var key = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
        await File.WriteAllBytesAsync(encrypted, Convert.FromBase64String(
            "Q1dDRgEBADEsfB8XQV0moai4FluU4dVcsnJGW/Bu4aE5yLezQ+AQRp+UkPHVBvwcAHWswiWp5juvc3Ma+BE="));

        Assert.Equal(CipherAlgorithm.MacGuffin, await FileCipher.DecryptAsync(encrypted, decrypted, key));
        Assert.Equal(new byte[] { 1, 2, 3, 0, 0 }, await File.ReadAllBytesAsync(decrypted));
    }

    [Theory]
    [InlineData(6, (byte)FileCipherMode.Ofb)]
    [InlineData(7, (byte)PaddingMode.ANSIX923)]
    public async Task RejectsChangesToValidatedFormatOptions(int offset, byte value)
    {
        var input = InDirectory("test.bin");
        var encrypted = InDirectory("test.cwenc");
        var decrypted = InDirectory("restored.bin");
        await File.WriteAllBytesAsync(input, [1, 2, 3]);
        await FileCipher.EncryptAsync(input, encrypted, CipherAlgorithm.RC6, _key);
        var contents = await File.ReadAllBytesAsync(encrypted);
        contents[offset] = value;
        await File.WriteAllBytesAsync(encrypted, contents);

        await Assert.ThrowsAsync<CryptographicException>(() => FileCipher.DecryptAsync(encrypted, decrypted, _key));
        Assert.False(File.Exists(decrypted));
    }

    [Theory]
    [InlineData(CipherAlgorithm.MacGuffin, 0)]
    [InlineData(CipherAlgorithm.MacGuffin, 8)]
    [InlineData(CipherAlgorithm.MacGuffin, 131081)]
    [InlineData(CipherAlgorithm.RC6, 0)]
    [InlineData(CipherAlgorithm.RC6, 16)]
    [InlineData(CipherAlgorithm.RC6, 131081)]
    public async Task RestoresOriginalBytesUsingAlgorithmFromHeader(CipherAlgorithm algorithm, int length)
    {
        var input = InDirectory("test.bin");
        var encrypted = InDirectory("test.cwenc");
        var decrypted = InDirectory("restored.bin");
        var data = RandomNumberGenerator.GetBytes(length);
        await File.WriteAllBytesAsync(input, data);

        await FileCipher.EncryptAsync(input, encrypted, algorithm, _key);
        var detected = await FileCipher.DecryptAsync(encrypted, decrypted, _key);

        Assert.Equal(algorithm, detected);
        Assert.Equal(data, await File.ReadAllBytesAsync(decrypted));
    }

    [Theory]
    [InlineData(CipherAlgorithm.MacGuffin)]
    [InlineData(CipherAlgorithm.RC6)]
    public async Task RejectsWrongKeyAndModifiedCiphertextWithoutCreatingOutput(CipherAlgorithm algorithm)
    {
        var input = InDirectory("test.bin");
        var encrypted = InDirectory("test.cwenc");
        var decrypted = InDirectory("restored.bin");
        await File.WriteAllBytesAsync(input, [1, 2, 3]);
        await FileCipher.EncryptAsync(input, encrypted, algorithm, _key);
        var wrongKey = (byte[])_key.Clone();
        wrongKey[0] ^= 1;

        await Assert.ThrowsAsync<CryptographicException>(() => FileCipher.DecryptAsync(encrypted, decrypted, wrongKey));
        Assert.False(File.Exists(decrypted));

        var bytes = await File.ReadAllBytesAsync(encrypted);
        bytes[^(32 + 1)] ^= 1;
        await File.WriteAllBytesAsync(encrypted, bytes);

        await Assert.ThrowsAsync<CryptographicException>(() => FileCipher.DecryptAsync(encrypted, decrypted, _key));
        Assert.False(File.Exists(decrypted));
    }

    [Fact]
    public async Task PreservesAnExistingOutputFile()
    {
        var input = InDirectory("test.bin");
        var encrypted = InDirectory("test.cwenc");
        var decrypted = InDirectory("restored.bin");
        await File.WriteAllBytesAsync(input, [1, 2, 3]);
        await File.WriteAllBytesAsync(decrypted, [4, 5, 6]);
        await FileCipher.EncryptAsync(input, encrypted, CipherAlgorithm.RC6, _key);

        await Assert.ThrowsAsync<IOException>(() => FileCipher.DecryptAsync(encrypted, decrypted, _key));

        Assert.Equal(new byte[] { 4, 5, 6 }, await File.ReadAllBytesAsync(decrypted));
        Assert.Equal(3, _directory.GetFiles().Length);
    }

    [Fact]
    public async Task CancelledEncryptionDoesNotCreateAnOutputFile()
    {
        var input = InDirectory("test.bin");
        var encrypted = InDirectory("test.cwenc");
        await File.WriteAllBytesAsync(input, [1, 2, 3]);
        var cancellation = new CancellationToken(canceled: true);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            FileCipher.EncryptAsync(input, encrypted, CipherAlgorithm.RC6, _key, cancellationToken: cancellation));

        Assert.False(File.Exists(encrypted));
    }

    public void Dispose()
    {
        foreach (var file in _directory.GetFiles())
        {
            file.Delete();
        }

        _directory.Delete();
    }

    private string InDirectory(string fileName) => Path.Combine(_directory.FullName, fileName);
}
