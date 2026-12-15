using Cw.Crypto;
using Xunit;

namespace Cw.Tests;

public sealed class MacGuffinTests
{
    // Vectors from https://hawkynt.github.io/Cipher/docs/algorithms/block-ciphers/macguffin.html
    [Theory]
    [InlineData("00000000000000000000000000000000", "0000000000000000", "A560AE037FDC2DB4")]
    [InlineData("000102030405060708090A0B0C0D0E0F", "0000000000000000", "C276ABC201A557D2")]
    [InlineData("000102030405060708090A0B0C0D0E0F", "0001020304050607", "DDD524724DAB18E8")]
    [InlineData("0123456789ABCDEFFEDCBA9876543210", "FFFFFFFFFFFFFFFF", "3BDFBD66105C3664")]
    public void EncryptAndDecryptMatchReferenceVectors(string keyHex, string plaintextHex, string ciphertextHex)
    {
        IBlockCipher cipher = new MacGuffinCipher(Convert.FromHexString(keyHex));
        var plaintext = Convert.FromHexString(plaintextHex);
        var ciphertext = Convert.FromHexString(ciphertextHex);
        var output = new byte[cipher.BlockSize];

        cipher.EncryptBlock(plaintext, output);
        Assert.Equal(ciphertext, output);

        cipher.DecryptBlock(ciphertext, output);
        Assert.Equal(plaintext, output);
    }

    [Fact]
    public void SupportsInPlaceEncryptionAndDecryption()
    {
        IBlockCipher cipher = new MacGuffinCipher(new byte[MacGuffinCipher.KeySizeInBytes]);
        var block = Convert.FromHexString("0102030405060708");
        var original = (byte[])block.Clone();

        cipher.EncryptBlock(block, block);
        Assert.False(original.AsSpan().SequenceEqual(block));

        cipher.DecryptBlock(block, block);
        Assert.Equal(original, block);
    }

    [Fact]
    public void RejectsWrongKeyAndBlockSizes()
    {
        Assert.Throws<ArgumentException>(() => new MacGuffinCipher(new byte[15]));

        IBlockCipher cipher = new MacGuffinCipher(new byte[MacGuffinCipher.KeySizeInBytes]);
        var block = new byte[cipher.BlockSize];
        var shortBlock = new byte[cipher.BlockSize - 1];

        Assert.Throws<ArgumentException>(() => cipher.EncryptBlock(shortBlock, block));
        Assert.Throws<ArgumentException>(() => cipher.DecryptBlock(block, shortBlock));
    }
}
