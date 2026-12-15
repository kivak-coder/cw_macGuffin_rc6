namespace Cw.Crypto;

public enum FileCipherMode : byte
{
    Ecb = 1,
    Cbc = 2,
    Pcbc = 3,
    Cfb = 4,
    Ofb = 5,
    Ctr = 6,
    RandomDelta = 7
}
