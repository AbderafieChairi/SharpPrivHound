using System;

namespace SharpPrivHound.Utils.Kerberos
{
    [Flags]
    public enum KerbTicketFlags : uint
    {
        Reserved = 0x80000000,
        Forwardable = 0x40000000,
        Forwarded = 0x20000000,
        Proxiable = 0x10000000,
        Proxy = 0x08000000,
        MayPostdate = 0x04000000,
        Postdated = 0x02000000,
        Invalid = 0x01000000,
        Renewable = 0x00800000,
        Initial = 0x00400000,
        PreAuthent = 0x00200000,
        HwAuthent = 0x00100000,
        OkAsDelegate = 0x00040000,
        NameCanonicalize = 0x00010000,
        EncPaRep = 0x00010000,
        Reserved1 = 0x00000001
    }

    public enum KerbEncryptionType : uint
    {
        Reserved0 = 0,
        DesCbcCrc = 1,
        DesCbcMd4 = 2,
        DesCbcMd5 = 3,
        Des3CbcMd5 = 5,
        Des3CbcSha1 = 7,
        Rc4Hmac = 23,
        Rc4HmacExp = 24,
        Aes128CtsHmacSha1 = 17,
        Aes256CtsHmacSha1 = 18,
        Aes128CtsHmacSha256 = 19,
        Aes256CtsHmacSha384 = 20
    }

    public enum KerbProtocolMessageType : uint
    {
        KerbQueryTicketCacheMessage = 1
    }
}
