using System.Buffers.Binary;
using System.Numerics;

namespace Cw.Crypto;

public sealed class RC6Cipher : IBlockCipher
{
    public const int BlockSizeInBytes = 16;
    private const int RoundCount = 20;
    private const uint InitialRoundKey = 0xB7E15163;
    private const uint RoundKeyIncrement = 0x9E3779B9;
    private readonly uint[] _roundKeys = new uint[2 * RoundCount + 4];

    public RC6Cipher(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (16 or 24 or 32))
        {
            throw new ArgumentException("Ключ RC6 должен содержать 16, 24 или 32 байта.", nameof(key));
        }

        ExpandKey(key);
    }

    public int BlockSize => BlockSizeInBytes;

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBlock(input, output);
        var (a, b, c, d) = ReadBlock(input);
        unchecked
        {
            b += _roundKeys[0];
            d += _roundKeys[1];
            for (var round = 1; round <= RoundCount; round++)
            {
                var t = Mix(b);
                var u = Mix(d);
                a = BitOperations.RotateLeft(a ^ t, (int)u) + _roundKeys[2 * round];
                c = BitOperations.RotateLeft(c ^ u, (int)t) + _roundKeys[2 * round + 1];
                (a, b, c, d) = (b, c, d, a);
            }

            a += _roundKeys[^2];
            c += _roundKeys[^1];
        }

        WriteBlock(output, a, b, c, d);
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBlock(input, output);
        var (a, b, c, d) = ReadBlock(input);
        unchecked
        {
            c -= _roundKeys[^1];
            a -= _roundKeys[^2];
            for (var round = RoundCount; round >= 1; round--)
            {
                (a, b, c, d) = (d, a, b, c);
                var t = Mix(b);
                var u = Mix(d);
                c = BitOperations.RotateRight(c - _roundKeys[2 * round + 1], (int)t) ^ u;
                a = BitOperations.RotateRight(a - _roundKeys[2 * round], (int)u) ^ t;
            }

            d -= _roundKeys[1];
            b -= _roundKeys[0];
        }

        WriteBlock(output, a, b, c, d);
    }

    private void ExpandKey(ReadOnlySpan<byte> key)
    {
        Span<uint> keyWords = stackalloc uint[key.Length / sizeof(uint)];
        for (var index = 0; index < keyWords.Length; index++)
        {
            keyWords[index] = BinaryPrimitives.ReadUInt32LittleEndian(key[(index * sizeof(uint))..]);
        }

        unchecked
        {
            _roundKeys[0] = InitialRoundKey;
            for (var index = 1; index < _roundKeys.Length; index++)
            {
                _roundKeys[index] = _roundKeys[index - 1] + RoundKeyIncrement;
            }

            uint a = 0, b = 0;
            var roundKeyIndex = 0;
            var keyWordIndex = 0;
            for (var index = 0; index < 3 * _roundKeys.Length; index++)
            {
                a = _roundKeys[roundKeyIndex] = BitOperations.RotateLeft(_roundKeys[roundKeyIndex] + a + b, 3);
                b = keyWords[keyWordIndex] = BitOperations.RotateLeft(keyWords[keyWordIndex] + a + b, (int)(a + b));
                roundKeyIndex = (roundKeyIndex + 1) % _roundKeys.Length;
                keyWordIndex = (keyWordIndex + 1) % keyWords.Length;
            }
        }

        keyWords.Clear();
    }

    private static uint Mix(uint word) => BitOperations.RotateLeft(unchecked(word * (2 * word + 1)), 5);

    private static (uint, uint, uint, uint) ReadBlock(ReadOnlySpan<byte> input) =>
        (BinaryPrimitives.ReadUInt32LittleEndian(input),
         BinaryPrimitives.ReadUInt32LittleEndian(input[4..]),
         BinaryPrimitives.ReadUInt32LittleEndian(input[8..]),
         BinaryPrimitives.ReadUInt32LittleEndian(input[12..]));

    private static void WriteBlock(Span<byte> output, uint a, uint b, uint c, uint d)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(output, a);
        BinaryPrimitives.WriteUInt32LittleEndian(output[4..], b);
        BinaryPrimitives.WriteUInt32LittleEndian(output[8..], c);
        BinaryPrimitives.WriteUInt32LittleEndian(output[12..], d);
    }

    private static void ValidateBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (input.Length != BlockSizeInBytes)
        {
            throw new ArgumentException("Блок RC6 должен содержать 16 байт.", nameof(input));
        }

        if (output.Length < BlockSizeInBytes)
        {
            throw new ArgumentException("Выходной буфер должен вмещать 16 байт.", nameof(output));
        }
    }
}
