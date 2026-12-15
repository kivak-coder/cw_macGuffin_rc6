namespace Cw.Crypto;

public interface IBlockCipher
{
    int BlockSize { get; }

    void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output);

    void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output);
}
