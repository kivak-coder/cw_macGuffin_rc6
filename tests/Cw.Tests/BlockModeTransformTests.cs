using System.Security.Cryptography;
using Cw.Crypto;
using Xunit;

namespace Cw.Tests;

public sealed class BlockModeTransformTests
{
    // The first two blocks of the AES-128 examples in NIST SP 800-38A, Appendix F.
    [Theory]
    [InlineData(FileCipherMode.Ecb, "000102030405060708090A0B0C0D0E0F", "3AD77BB40D7A3660A89ECAF32466EF97F5D3D58503B9699DE785895A96FDBAAF")]
    [InlineData(FileCipherMode.Cbc, "000102030405060708090A0B0C0D0E0F", "7649ABAC8119B246CEE98E9B12E9197D5086CB9B507219EE95DB113A917678B2")]
    [InlineData(FileCipherMode.Cfb, "000102030405060708090A0B0C0D0E0F", "3B3FD92EB72DAD20333449F8E83CFB4AC8A64537A0B3A93FCDE3CDAD9F1CE58B")]
    [InlineData(FileCipherMode.Ofb, "000102030405060708090A0B0C0D0E0F", "3B3FD92EB72DAD20333449F8E83CFB4A7789508D16918F03F53C52DAC54ED825")]
    [InlineData(FileCipherMode.Ctr, "F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF", "874D6191B620E3261BEF6864990DB6CE9806F66B7970FDFF8617187BB9FFFDFF")]
    public void MatchesNistVectorsAcrossBlocks(FileCipherMode mode, string initialHex, string ciphertextHex)
    {
        using var aes = Aes.Create();
        aes.Key = Convert.FromHexString("2B7E151628AED2A6ABF7158809CF4F3C");
        var cipher = new AesBlockCipher(aes);
        var initial = Convert.FromHexString(initialHex);
        var plaintext = Convert.FromHexString("6BC1BEE22E409F96E93D7E117393172AAE2D8A571E03AC9C9EB76FAC45AF8E51");
        var ciphertext = Convert.FromHexString(ciphertextHex);
        var output = new byte[plaintext.Length];
        var encryptor = new BlockModeTransform(cipher, mode, initial);
        var decryptor = new BlockModeTransform(cipher, mode, initial);

        for (var offset = 0; offset < plaintext.Length; offset += cipher.BlockSize)
        {
            encryptor.Transform(plaintext.AsSpan(offset, cipher.BlockSize), output.AsSpan(offset, cipher.BlockSize),
                decrypt: false);
        }

        Assert.Equal(ciphertext, output);

        for (var offset = 0; offset < ciphertext.Length; offset += cipher.BlockSize)
        {
            decryptor.Transform(ciphertext.AsSpan(offset, cipher.BlockSize), output.AsSpan(offset, cipher.BlockSize),
                decrypt: true);
        }

        Assert.Equal(plaintext, output);
    }

    [Theory]
    [InlineData(FileCipherMode.Ecb, false)]
    [InlineData(FileCipherMode.Ecb, true)]
    [InlineData(FileCipherMode.Ctr, false)]
    [InlineData(FileCipherMode.Ctr, true)]
    [InlineData(FileCipherMode.RandomDelta, false)]
    [InlineData(FileCipherMode.RandomDelta, true)]
    [InlineData(FileCipherMode.Cbc, true)]
    [InlineData(FileCipherMode.Cfb, true)]
    public void BatchedProcessingMatchesSequentialProcessingAcrossBufferBoundaries(FileCipherMode mode, bool decrypt)
    {
        var key = new byte[16];
        foreach (var cipher in new IBlockCipher[] { new MacGuffinCipher(key), new RC6Cipher(key) })
        {
            var blockSize = cipher.BlockSize;
            var initial = new byte[blockSize];
            initial.AsSpan().Fill(0xFF);
            initial[^1] = 0xFB;
            var batchSizes = new[] { 300 * blockSize, 320 * blockSize, 3 * blockSize };
            var input = RandomNumberGenerator.GetBytes(batchSizes.Sum());
            var expected = new byte[input.Length];
            var actual = new byte[input.Length];
            var sequential = new BlockModeTransform(cipher, mode, initial);
            var batched = new BlockModeTransform(cipher, mode, initial);

            for (var offset = 0; offset < input.Length; offset += blockSize)
            {
                sequential.Transform(input.AsSpan(offset, blockSize), expected.AsSpan(offset, blockSize), decrypt);
            }

            var position = 0;
            foreach (var batchSize in batchSizes)
            {
                batched.TransformBlocks(input.AsMemory(position, batchSize), actual.AsMemory(position, batchSize),
                    decrypt, CancellationToken.None);
                position += batchSize;
            }

            Assert.Equal(expected, actual);
        }
    }

    private sealed class AesBlockCipher(Aes aes) : IBlockCipher
    {
        public int BlockSize => aes.BlockSize / 8;

        public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output) =>
            aes.EncryptEcb(input, output, PaddingMode.None);

        public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output) =>
            aes.DecryptEcb(input, output, PaddingMode.None);
    }
}
