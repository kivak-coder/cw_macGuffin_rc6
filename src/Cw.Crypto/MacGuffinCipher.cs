using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Cw.Crypto;

public sealed class MacGuffinCipher : IBlockCipher
{
    public const int BlockSizeInBytes = 8;
    public const int KeySizeInBytes = 16;

    private const int RoundCount = 32;
    private const int RoundKeyWordCount = 3;

    // The MacGuffin specification selects two input bits from each of three words.
    private static readonly byte[][] SBoxInputBits =
    [
        [2, 5, 6, 9, 11, 13],
        [1, 4, 7, 10, 8, 14],
        [3, 6, 8, 13, 0, 15],
        [12, 14, 1, 2, 4, 10],
        [0, 10, 3, 14, 6, 12],
        [7, 8, 12, 15, 1, 5],
        [9, 15, 5, 11, 2, 7],
        [11, 13, 0, 4, 3, 9],
    ];

    // Two-bit outputs of S1–S8 in the input order specified by Blaze and Schneier.
    private static readonly byte[][] SBoxes =
    [
        [
            2, 0, 0, 3, 3, 1, 1, 0, 0, 2, 3, 0, 3, 3, 2, 1,
            1, 2, 2, 0, 0, 2, 2, 3, 1, 3, 3, 1, 0, 1, 1, 2,
            0, 3, 1, 2, 2, 2, 2, 0, 3, 0, 0, 3, 0, 1, 3, 1,
            3, 1, 2, 3, 3, 1, 1, 2, 1, 2, 2, 0, 1, 0, 0, 3,
        ],
        [
            3, 1, 1, 3, 2, 0, 2, 1, 0, 3, 3, 0, 1, 2, 0, 2,
            3, 2, 1, 0, 0, 1, 3, 2, 2, 0, 0, 3, 1, 3, 2, 1,
            0, 3, 2, 2, 1, 2, 3, 1, 2, 1, 0, 3, 3, 0, 1, 0,
            1, 3, 2, 0, 2, 1, 0, 2, 3, 0, 1, 1, 0, 2, 3, 3,
        ],
        [
            2, 3, 0, 1, 3, 0, 2, 3, 0, 1, 1, 0, 3, 0, 1, 2,
            1, 0, 3, 2, 2, 1, 1, 2, 3, 2, 0, 3, 0, 3, 2, 1,
            3, 1, 0, 2, 0, 3, 3, 0, 2, 0, 3, 3, 1, 2, 0, 1,
            3, 0, 1, 3, 0, 2, 2, 1, 1, 3, 2, 1, 2, 0, 1, 2,
        ],
        [
            1, 3, 3, 2, 2, 3, 1, 1, 0, 0, 0, 3, 3, 0, 2, 1,
            1, 0, 0, 1, 2, 0, 1, 2, 3, 1, 2, 2, 0, 2, 3, 3,
            2, 1, 0, 3, 3, 0, 0, 0, 2, 2, 3, 1, 1, 3, 3, 2,
            3, 3, 1, 0, 1, 1, 2, 3, 1, 2, 0, 1, 2, 0, 0, 2,
        ],
        [
            0, 2, 2, 3, 0, 0, 1, 2, 1, 0, 2, 1, 3, 3, 0, 1,
            2, 1, 1, 0, 1, 3, 3, 2, 3, 1, 0, 3, 2, 2, 3, 0,
            0, 3, 0, 2, 1, 2, 3, 1, 2, 1, 3, 2, 1, 0, 2, 3,
            3, 0, 3, 3, 2, 0, 1, 3, 0, 2, 1, 0, 0, 1, 2, 1,
        ],
        [
            2, 2, 1, 3, 2, 0, 3, 0, 3, 1, 0, 2, 0, 3, 2, 1,
            0, 0, 3, 1, 1, 3, 0, 2, 2, 0, 1, 3, 1, 1, 3, 2,
            3, 0, 2, 1, 3, 0, 1, 2, 0, 3, 2, 1, 2, 3, 1, 2,
            1, 3, 0, 2, 0, 1, 2, 1, 1, 0, 3, 0, 3, 2, 0, 3,
        ],
        [
            0, 3, 3, 0, 0, 3, 2, 1, 3, 0, 0, 3, 2, 1, 3, 2,
            1, 2, 2, 1, 3, 1, 1, 2, 1, 0, 2, 3, 0, 2, 1, 0,
            1, 0, 0, 3, 3, 3, 3, 2, 2, 1, 1, 0, 1, 2, 2, 1,
            2, 3, 3, 1, 0, 0, 2, 3, 0, 2, 1, 0, 3, 1, 0, 2,
        ],
        [
            3, 1, 0, 3, 2, 3, 0, 2, 0, 2, 3, 1, 3, 1, 1, 0,
            2, 2, 3, 1, 1, 0, 2, 3, 1, 0, 0, 2, 2, 3, 1, 0,
            1, 0, 3, 1, 0, 2, 1, 1, 3, 0, 2, 2, 2, 2, 0, 3,
            0, 3, 0, 2, 2, 3, 3, 0, 3, 1, 1, 1, 1, 0, 2, 3,
        ],
    ];

    private readonly ushort[] _roundKeys = new ushort[RoundCount * RoundKeyWordCount];

    public MacGuffinCipher(ReadOnlySpan<byte> key)
    {
        if (key.Length != KeySizeInBytes)
        {
            throw new ArgumentException("Ключ MacGuffin должен содержать 16 байт.", nameof(key));
        }

        ExpandKey(key);
    }

    public int BlockSize => BlockSizeInBytes;

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output) =>
        TransformBlock(input, output, decrypt: false);

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output) =>
        TransformBlock(input, output, decrypt: true);

    private void ExpandKey(ReadOnlySpan<byte> key)
    {
        Span<byte> block = stackalloc byte[BlockSizeInBytes];
        for (var offset = 0; offset < key.Length; offset += BlockSizeInBytes)
        {
            key.Slice(offset, BlockSizeInBytes).CopyTo(block);

            for (var round = 0; round < RoundCount; round++)
            {
                TransformBlock(block, block, decrypt: false);
                for (var word = 0; word < RoundKeyWordCount; word++)
                {
                    var keyIndex = round * RoundKeyWordCount + word;
                    _roundKeys[keyIndex] ^= BinaryPrimitives.ReadUInt16LittleEndian(block[(word * sizeof(ushort))..]);
                }
            }
        }

        CryptographicOperations.ZeroMemory(block);
    }

    private void TransformBlock(ReadOnlySpan<byte> input, Span<byte> output, bool decrypt)
    {
        if (input.Length != BlockSizeInBytes)
        {
            throw new ArgumentException("Блок MacGuffin должен содержать 8 байт.", nameof(input));
        }

        if (output.Length < BlockSizeInBytes)
        {
            throw new ArgumentException("Выходной буфер должен вмещать 8 байт.", nameof(output));
        }

        Span<ushort> words = stackalloc ushort[BlockSizeInBytes / sizeof(ushort)];
        for (var index = 0; index < words.Length; index++)
        {
            words[index] = BinaryPrimitives.ReadUInt16LittleEndian(input[(index * sizeof(ushort))..]);
        }

        for (var index = 0; index < RoundCount; index++)
        {
            var round = decrypt ? RoundCount - 1 - index : index;
            var target = round % words.Length;
            var keyIndex = round * RoundKeyWordCount;
            var a = words[(target + 1) % words.Length] ^ _roundKeys[keyIndex];
            var b = words[(target + 2) % words.Length] ^ _roundKeys[keyIndex + 1];
            var c = words[(target + 3) % words.Length] ^ _roundKeys[keyIndex + 2];
            words[target] ^= Substitute(a, b, c);
        }

        for (var index = 0; index < words.Length; index++)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(output[(index * sizeof(ushort))..], words[index]);
        }
    }

    private static ushort Substitute(int a, int b, int c)
    {
        var result = 0;
        for (var box = 0; box < SBoxes.Length; box++)
        {
            var positions = SBoxInputBits[box];
            var input = GetBit(a, positions[0])
                | (GetBit(a, positions[1]) << 1)
                | (GetBit(b, positions[2]) << 2)
                | (GetBit(b, positions[3]) << 3)
                | (GetBit(c, positions[4]) << 4)
                | (GetBit(c, positions[5]) << 5);
            result |= SBoxes[box][input] << (2 * box);
        }

        return (ushort)result;
    }

    private static int GetBit(int word, int position) => (word >> position) & 1;
}
