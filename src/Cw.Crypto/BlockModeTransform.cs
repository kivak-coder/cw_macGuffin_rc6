namespace Cw.Crypto;

internal sealed class BlockModeTransform
{
    private const int MinimumParallelBlocks = 128;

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

    public void TransformBlocks(ReadOnlyMemory<byte> input, Memory<byte> output, bool decrypt,
        CancellationToken cancellationToken)
    {
        var blockSize = _cipher.BlockSize;
        var blockCount = input.Length / blockSize;
        var usesCounter = _mode is FileCipherMode.Ctr or FileCipherMode.RandomDelta;
        var decryptsFeedback = decrypt && (_mode is FileCipherMode.Cbc or FileCipherMode.Cfb);

        if (blockCount < MinimumParallelBlocks || Environment.ProcessorCount == 1 ||
            !(_mode == FileCipherMode.Ecb || usesCounter || decryptsFeedback))
        {
            for (var offset = 0; offset < input.Length; offset += blockSize)
            {
                cancellationToken.ThrowIfCancellationRequested();
                Transform(input.Span.Slice(offset, blockSize), output.Span.Slice(offset, blockSize), decrypt);
            }

            return;
        }

        Parallel.For(0, blockCount, new ParallelOptions { CancellationToken = cancellationToken },
            index => TransformIndependentBlock(input.Span, output.Span, index, decrypt));

        if (usesCounter)
        {
            AddCounter(_state, blockCount);
        }
        else if (decryptsFeedback)
        {
            input.Span[^blockSize..].CopyTo(_state);
        }
    }

    private void TransformIndependentBlock(ReadOnlySpan<byte> input, Span<byte> output, int index, bool decrypt)
    {
        var blockSize = _cipher.BlockSize;
        var offset = index * blockSize;
        var source = input.Slice(offset, blockSize);
        var destination = output.Slice(offset, blockSize);

        switch (_mode)
        {
            case FileCipherMode.Ecb:
                TransformBlock(source, destination, decrypt);
                break;
            case FileCipherMode.Cbc:
            case FileCipherMode.Cfb:
                ReadOnlySpan<byte> previous = offset == 0 ? _state : input.Slice(offset - blockSize, blockSize);
                if (_mode == FileCipherMode.Cbc)
                {
                    TransformWithState(source, destination, previous, decrypt: true);
                }
                else
                {
                    _cipher.EncryptBlock(previous, destination);
                    Xor(destination, source);
                }

                break;
            case FileCipherMode.Ctr:
            case FileCipherMode.RandomDelta:
                Span<byte> counter = stackalloc byte[blockSize];
                AddCounter(counter, index);
                if (_mode == FileCipherMode.Ctr)
                {
                    _cipher.EncryptBlock(counter, destination);
                    Xor(destination, source);
                }
                else
                {
                    TransformWithState(source, destination, counter, decrypt);
                }

                break;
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
                TransformWithState(input, output, _state, decrypt);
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
                AddCounter(_state, 1);
                break;
            case FileCipherMode.RandomDelta:
                TransformWithState(input, output, _state, decrypt);
                AddCounter(_state, 1);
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

    private void TransformWithState(ReadOnlySpan<byte> input, Span<byte> output, ReadOnlySpan<byte> state, bool decrypt)
    {
        if (decrypt)
        {
            _cipher.DecryptBlock(input, output);
            Xor(output, state);
        }
        else
        {
            Span<byte> buffer = stackalloc byte[_cipher.BlockSize];
            input.CopyTo(buffer);
            Xor(buffer, state);
            _cipher.EncryptBlock(buffer, output);
        }
    }

    private void AddCounter(Span<byte> destination, int blocks)
    {
        long carry = 0;
        for (var index = _state.Length - 1; index >= 0; index--)
        {
            var sum = _state[index] + (long)_step[index] * blocks + carry;
            destination[index] = (byte)(sum & 0xFF);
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
