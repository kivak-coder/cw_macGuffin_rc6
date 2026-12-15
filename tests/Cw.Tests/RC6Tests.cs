using Cw.Crypto;
using Xunit;

namespace Cw.Tests;

public sealed class RC6Tests
{
    // Test vectors from the appendix of The RC6 Block Cipher, version 1.1.
    [Theory]
    [InlineData("00000000000000000000000000000000", "00000000000000000000000000000000", "8FC3A53656B1F778C129DF4E9848A41E")]
    [InlineData("0123456789ABCDEF0112233445566778", "02132435465768798A9BACBDCEDFE0F1", "524E192F4715C6231F51F6367EA43F18")]
    [InlineData("0123456789ABCDEF0112233445566778899AABBCCDDEEFF0", "02132435465768798A9BACBDCEDFE0F1", "688329D019E505041E52E92AF95291D4")]
    [InlineData("0123456789ABCDEF0112233445566778899AABBCCDDEEFF01032547698BADCFE", "02132435465768798A9BACBDCEDFE0F1", "C8241816F0D7E48920AD16A1674E5D48")]
    public void EncryptAndDecryptMatchReferenceVectors(string keyHex, string plaintextHex, string ciphertextHex)
    {
        IBlockCipher cipher = new RC6Cipher(Convert.FromHexString(keyHex));
        var plaintext = Convert.FromHexString(plaintextHex);
        var ciphertext = Convert.FromHexString(ciphertextHex);
        var output = new byte[cipher.BlockSize];

        cipher.EncryptBlock(plaintext, output);
        Assert.Equal(ciphertext, output);

        cipher.DecryptBlock(ciphertext, output);
        Assert.Equal(plaintext, output);
    }
}
