namespace Cw.Crypto;

internal sealed class BlockModeTransform
{
    private readonly IBlockCipher _cipher;
    private readonly FileCipherMode _mode;
    private readonly byte[] _state;
    private readonly byte[] _step;

    public BlockModeTransform(IBlockCipher cipher, FileCipherMode mode, ReadOnlySpan<byte> initial)
    {
        _cipher = cipher;
        _mode = mode;
        _state = initial.ToArray();
        _step = new byte[cipher.BlockSize];

        if (mode == FileCipherMode.RandomDelta)
        {
            initial[(initial.Length / 2)..].CopyTo(_step.AsSpan(_step.Length / 2));
        }
        else
        {
            _step[^1] = 1;
        }
    }

    public void Transform(ReadOnlySpan<byte> input, Span<byte> output, bool decrypt)
    {
        switch (_mode)
        {
            case FileCipherMode.Ecb:
                TransformBlock(input, output, decrypt);
                break;
            case FileCipherMode.Cbc:
            case FileCipherMode.Pcbc:
                TransformWithState(input, output, decrypt);
                if (_mode == FileCipherMode.Pcbc)
                {
                    input.CopyTo(_state);
                    Xor(_state, output);
                }
                else if (decrypt)
                {
                    input.CopyTo(_state);
                }
                else
                {
                    output.CopyTo(_state);
                }

                break;
            case FileCipherMode.Cfb:
                _cipher.EncryptBlock(_state, output);
                Xor(output, input);
                if (decrypt)
                {
                    input.CopyTo(_state);
                }
                else
                {
                    output.CopyTo(_state);
                }

                break;
            case FileCipherMode.Ofb:
                _cipher.EncryptBlock(_state, _state);
                _state.CopyTo(output);
                Xor(output, input);
                break;
            case FileCipherMode.Ctr:
                _cipher.EncryptBlock(_state, output);
                Xor(output, input);
                AdvanceCounter();
                break;
            case FileCipherMode.RandomDelta:
                TransformWithState(input, output, decrypt);
                AdvanceCounter();
                break;
            default:
                throw new InvalidDataException("Неизвестный режим шифрования.");
        }
    }

    private void TransformBlock(ReadOnlySpan<byte> input, Span<byte> output, bool decrypt)
    {
        if (decrypt)
        {
            _cipher.DecryptBlock(input, output);
        }
        else
        {
            _cipher.EncryptBlock(input, output);
        }
    }

    private void TransformWithState(ReadOnlySpan<byte> input, Span<byte> output, bool decrypt)
    {
        if (decrypt)
        {
            _cipher.DecryptBlock(input, output);
            Xor(output, _state);
        }
        else
        {
            Span<byte> buffer = stackalloc byte[_cipher.BlockSize];
            input.CopyTo(buffer);
            Xor(buffer, _state);
            _cipher.EncryptBlock(buffer, output);
        }
    }

    private void AdvanceCounter()
    {
        var carry = 0;
        for (var index = _state.Length - 1; index >= 0; index--)
        {
            var sum = _state[index] + _step[index] + carry;
            _state[index] = (byte)(sum & 0xFF);
            carry = sum >> 8;
        }
    }

    private static void Xor(Span<byte> block, ReadOnlySpan<byte> mask)
    {
        for (var index = 0; index < block.Length; index++)
        {
            block[index] ^= mask[index];
        }
    }
}
