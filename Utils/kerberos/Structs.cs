using System;
using System.Runtime.InteropServices;

namespace SharpPrivHound.Utils.Kerberos
{
    [StructLayout(LayoutKind.Sequential)]
    public struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
    public struct LsaString
    {
        public ushort Length;
        public ushort MaximumLength;
        [MarshalAs(UnmanagedType.LPStr)]
        public string Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct LsaUnicodeString
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SecurityLogonSessionData
    {
        public uint Size;
        public Luid LoginId;
        public LsaUnicodeString Username;
        public LsaUnicodeString LoginDomain;
        public LsaUnicodeString AuthenticationPackage;
        public uint LogonType;
        public uint Session;
        public IntPtr Sid;
        public ulong LoginTime;
        public LsaUnicodeString LogonServer;
        public LsaUnicodeString DnsDomainName;
        public LsaUnicodeString Upn;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct KerbQueryTicketCacheRequest
    {
        public KerbProtocolMessageType MessageType;
        public Luid LogonId;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct KerbQueryTicketCacheResponse
    {
        public KerbProtocolMessageType MessageType;
        public int CountOfTickets;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct KerbTicketCacheInfo
    {
        public LsaUnicodeString ServerName;
        public LsaUnicodeString RealmName;
        public long StartTime;
        public long EndTime;
        public long RenewTime;
        public int EncryptionType;
        public uint TicketFlags;
    }
}
