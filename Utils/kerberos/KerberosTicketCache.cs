using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace SharpPrivHound.Utils.Kerberos
{
    public sealed class KerberosTicket
    {
        public string User { get; set; }
        public string ServerName { get; set; }
        public string RealmName { get; set; }
        public DateTime? StartTime { get; set; }
        public DateTime? EndTime { get; set; }
        public DateTime? RenewTime { get; set; }
        public string EncryptionType { get; set; }
        public string TicketFlags { get; set; }
    }

    public static class KerberosTicketCache
    {
        [DllImport("secur32.dll", SetLastError = false)]
        private static extern int LsaConnectUntrusted(out IntPtr lsaHandle);

        [DllImport("secur32.dll", SetLastError = false)]
        private static extern int LsaRegisterLogonProcess(
            LsaString logonProcessName, out IntPtr lsaHandle, out ulong securityMode);

        [DllImport("secur32.dll", SetLastError = false)]
        private static extern int LsaLookupAuthenticationPackage(
            IntPtr lsaHandle, ref LsaString packageName, out int authenticationPackage);

        [DllImport("secur32.dll", SetLastError = false)]
        private static extern int LsaCallAuthenticationPackage(
            IntPtr lsaHandle, int authenticationPackage,
            ref KerbQueryTicketCacheRequest submitBuffer, int submitBufferLength,
            out IntPtr returnBuffer, out int returnBufferLength, out int protocolStatus);

        [DllImport("secur32.dll", SetLastError = false)]
        private static extern int LsaDeregisterLogonProcess(IntPtr lsaHandle);

        [DllImport("secur32.dll", SetLastError = false)]
        private static extern uint LsaEnumerateLogonSessions(
            out ulong logonSessionCount, out IntPtr logonSessionList);

        [DllImport("secur32.dll", SetLastError = false)]
        private static extern uint LsaGetLogonSessionData(
            IntPtr luid, out IntPtr logonSessionData);

        [DllImport("secur32.dll", SetLastError = false)]
        private static extern uint LsaFreeReturnBuffer(IntPtr buffer);

        public static List<KerberosTicket> ListAvailableTickets()
        {
            return ListAvailableTickets(false);
        }

        public static List<KerberosTicket> ListAvailableTickets(bool includeAllUsers)
        {
            var tickets = new List<KerberosTicket>();

            if (!includeAllUsers)
            {
                IntPtr currentHandle = IntPtr.Zero;
                if (LsaConnectUntrusted(out currentHandle) == 0 &&
                    currentHandle != IntPtr.Zero)
                {
                    try
                    {
                        QueryTickets(currentHandle, new Luid(), null, tickets);
                    }
                    finally
                    {
                        LsaDeregisterLogonProcess(currentHandle);
                    }
                }
                return tickets;
            }

            if (!IsElevated())
                throw new UnauthorizedAccessException(
                    "All-user Kerberos ticket enumeration requires an elevated process.");

            IntPtr sessionHandle = IntPtr.Zero;
            string logonName = "SharpPrivHound";
            var logonProcess = new LsaString
            {
                Length = (ushort)logonName.Length,
                MaximumLength = (ushort)(logonName.Length + 1),
                Buffer = logonName
            };
            ulong securityMode;
            if (LsaRegisterLogonProcess(logonProcess, out sessionHandle, out securityMode) != 0 ||
                sessionHandle == IntPtr.Zero)
                return tickets;

            IntPtr luidPointer = IntPtr.Zero;
            ulong sessionCount;
            try
            {
                if (LsaEnumerateLogonSessions(out sessionCount, out luidPointer) == 0)
                {
                    if (sessionCount > 4096)
                        sessionCount = 4096;

                    int luidSize = Marshal.SizeOf(typeof(Luid));
                    for (ulong i = 0; i < sessionCount; i++)
                    {
                        if (luidPointer == IntPtr.Zero) break;
                        long offset;
                        try
                        {
                            offset = checked((long)i * luidSize);
                        }
                        catch (OverflowException)
                        {
                            break;
                        }
                        IntPtr luid = (IntPtr)(luidPointer.ToInt64() + offset);
                        IntPtr sessionDataPointer;
                        if (LsaGetLogonSessionData(luid, out sessionDataPointer) != 0 ||
                            sessionDataPointer == IntPtr.Zero)
                            continue;

                        try
                        {
                            var data = (SecurityLogonSessionData)
                                Marshal.PtrToStructure(sessionDataPointer, typeof(SecurityLogonSessionData));
                            if (data.Sid == IntPtr.Zero)
                                continue;

                            string domain = ReadUnicode(data.LoginDomain);
                            string username = ReadUnicode(data.Username);
                            string upn = ReadUnicode(data.Upn);
                            string user = !string.IsNullOrEmpty(upn) ? upn
                                : (!string.IsNullOrEmpty(domain) && !string.IsNullOrEmpty(username)
                                    ? domain + "\\" + username : username);

                            var luidValue = data.LoginId;
                            QueryTickets(sessionHandle, luidValue, user, tickets);
                        }
                        finally
                        {
                            if (sessionDataPointer != IntPtr.Zero)
                                LsaFreeReturnBuffer(sessionDataPointer);
                        }
                    }
                }
            }
            finally
            {
                if (luidPointer != IntPtr.Zero)
                    LsaFreeReturnBuffer(luidPointer);
                LsaDeregisterLogonProcess(sessionHandle);
            }

            return tickets;
        }

        private static void QueryTickets(IntPtr lsaHandle, Luid logonId,
            string user, List<KerberosTicket> tickets)
        {
            string packageName = "kerberos";
            var package = new LsaString
            {
                Length = (ushort)packageName.Length,
                MaximumLength = (ushort)(packageName.Length + 1),
                Buffer = packageName
            };
            int authenticationPackage;
            if (LsaLookupAuthenticationPackage(lsaHandle, ref package, out authenticationPackage) != 0)
                return;

            var request = new KerbQueryTicketCacheRequest
            {
                MessageType = KerbProtocolMessageType.KerbQueryTicketCacheMessage,
                LogonId = logonId
            };
            IntPtr returnBuffer;
            int returnBufferLength = 0;
            int protocolStatus;
            if (LsaCallAuthenticationPackage(lsaHandle, authenticationPackage,
                    ref request, Marshal.SizeOf(request), out returnBuffer,
                    out returnBufferLength, out protocolStatus) != 0 ||
                returnBuffer == IntPtr.Zero)
                return;

            try
            {
                int responseSize = Marshal.SizeOf(typeof(KerbQueryTicketCacheResponse));
                if (returnBufferLength < responseSize)
                    return;

                var response = (KerbQueryTicketCacheResponse)
                    Marshal.PtrToStructure(returnBuffer, typeof(KerbQueryTicketCacheResponse));
                if (response.CountOfTickets <= 0 ||
                    response.CountOfTickets > 4096)
                    return;

                int ticketSize = Marshal.SizeOf(typeof(KerbTicketCacheInfo));
                for (int i = 0; i < response.CountOfTickets; i++)
                {
                    long offset;
                    try
                    {
                        offset = checked(8 + i * ticketSize);
                    }
                    catch (OverflowException)
                    {
                        break;
                    }
                    if (offset < 0 ||
                        offset + ticketSize > returnBufferLength)
                        break;

                    IntPtr ticketPointer = (IntPtr)(returnBuffer.ToInt64() + offset);
                    var ticket = (KerbTicketCacheInfo)
                        Marshal.PtrToStructure(ticketPointer, typeof(KerbTicketCacheInfo));

                    tickets.Add(new KerberosTicket
                    {
                        User = user,
                        ServerName = ReadUnicode(ticket.ServerName),
                        RealmName = ReadUnicode(ticket.RealmName),
                        StartTime = FromFileTime(ticket.StartTime),
                        EndTime = FromFileTime(ticket.EndTime),
                        RenewTime = FromFileTime(ticket.RenewTime),
                        EncryptionType = Enum.IsDefined(typeof(KerbEncryptionType), (uint)ticket.EncryptionType)
                            ? ((KerbEncryptionType)ticket.EncryptionType).ToString()
                            : "0x" + ((uint)ticket.EncryptionType).ToString("X"),
                        TicketFlags = ((KerbTicketFlags)ticket.TicketFlags).ToString()
                    });
                }
            }
            finally
            {
                if (returnBuffer != IntPtr.Zero)
                    LsaFreeReturnBuffer(returnBuffer);
            }
        }

        private static string ReadUnicode(LsaUnicodeString value)
        {
            if (value.Buffer == IntPtr.Zero || value.Length <= 0)
                return null;
            int chars = value.Length / 2;
            if (chars > 32768)
                chars = 32768;
            try
            {
                return Marshal.PtrToStringUni(value.Buffer, chars);
            }
            catch (ArgumentException)
            {
                return null;
            }
        }

        private static DateTime? FromFileTime(long fileTime)
        {
            if (fileTime <= 0)
                return null;
            try
            {
                return DateTime.FromFileTime(fileTime);
            }
            catch
            {
                return null;
            }
        }

        private static bool IsElevated()
        {
            try
            {
                using (var identity = WindowsIdentity.GetCurrent())
                {
                    var principal = new WindowsPrincipal(identity);
                    return principal.IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch
            {
                return false;
            }
        }
    }
}
