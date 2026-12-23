using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors.NamedPipes
{
    internal static class NamedPipeSecurityAnalyzer
    {
        private static readonly IntPtr InvalidHandleValue = new IntPtr(-1);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateFileW(
            string fileName,
            uint desiredAccess,
            uint shareMode,
            IntPtr securityAttributes,
            uint creationDisposition,
            uint flagsAndAttributes,
            IntPtr templateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("ntdll.dll", SetLastError = true)]
        private static extern int NtQuerySecurityObject(
            IntPtr handle,
            uint securityInformation,
            IntPtr securityDescriptor,
            uint length,
            out uint lengthNeeded);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(
            IntPtr securityDescriptor,
            uint requestedRevision,
            uint securityInformation,
            out IntPtr stringSecurityDescriptor,
            out uint stringSecurityDescriptorLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr LocalFree(IntPtr hMem);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetNamedPipeServerProcessId(IntPtr pipe, out uint serverProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, int processId);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

        private static readonly HashSet<string> LowPrivSids = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "S-1-1-0",      // Everyone
            "S-1-5-11",     // Authenticated Users
            "S-1-5-32-545", // Users
            "S-1-5-32-546", // Guests
            "S-1-5-32-547", // Power Users
            "S-1-5-4",      // Interactive
            "S-1-5-2",      // Network
            "S-1-5-7"       // Anonymous Logon
        };

        private static readonly HashSet<string> PrivilegedSids = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "S-1-5-18",     // SYSTEM
            "S-1-5-19",     // LOCAL SERVICE
            "S-1-5-20",     // NETWORK SERVICE
            "S-1-5-32-544"  // Administrators
        };

        private const FileSystemRights WriteMask =
            FileSystemRights.Write | FileSystemRights.WriteData | FileSystemRights.AppendData |
            FileSystemRights.FullControl | FileSystemRights.Modify |
            FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

        // FILE_CREATE_PIPE_INSTANCE (0x0004): right to create an additional instance of a
        // named pipe. Granting this to an unprivileged principal enables pipe squatting /
        // pre-creation of a well-known pipe, which can then impersonate a privileged client.
        private const int FileCreatePipeInstance = 0x0004;

        public static List<NamedPipeInfo> EnumeratePipes()
        {
            var result = new List<NamedPipeInfo>();
            try
            {
                string[] pipeFiles = Directory.GetFiles(@"\\.\pipe\");
                foreach (string pipePath in pipeFiles)
                {
                    string pipeName = pipePath.Replace(@"\\.\pipe\", "");
                    if (string.IsNullOrEmpty(pipeName)) continue;

                    // Query DACL, Owner, and Server PID on a single native handle first so we
                    // do not consume multiple listening instances or hit File.GetAccessControl error 87.
                    string sddl = TryGetNativePipeInfo(pipePath, out int serverPid);
                    if (string.IsNullOrEmpty(sddl))
                    {
                        try
                        {
                            var security = File.GetAccessControl(pipePath);
                            sddl = security.GetSecurityDescriptorSddlForm(AccessControlSections.All);
                        }
                        catch { }
                    }

                    if (!string.IsNullOrEmpty(sddl))
                        result.Add(new NamedPipeInfo(pipeName, sddl, serverPid));
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Error enumerating pipes: {ex.Message}", "warn");
            }
            return result;
        }

        private static string TryGetNativePipeInfo(string pipePath, out int serverPid)
        {
            serverPid = 0;
            const uint readControl = 0x20000;
            const uint fileReadAttributes = 0x0080;
            const uint fileShareReadWrite = 3;
            const uint openExisting = 3;
            const uint ownerSecurityInformation = 1;
            const uint daclSecurityInformation = 4;

            IntPtr handle = CreateFileW(pipePath, readControl | fileReadAttributes, fileShareReadWrite,
                IntPtr.Zero, openExisting, 0, IntPtr.Zero);
            if (handle == IntPtr.Zero || handle == InvalidHandleValue)
            {
                int firstErr = Marshal.GetLastWin32Error();
                if (firstErr == 5)
                {
                    handle = CreateFileW(pipePath, readControl, fileShareReadWrite,
                        IntPtr.Zero, openExisting, 0, IntPtr.Zero);
                }
                if (handle == IntPtr.Zero || handle == InvalidHandleValue)
                {
                    return null;
                }
            }

            IntPtr securityDescriptor = IntPtr.Zero;
            IntPtr stringSecurityDescriptor = IntPtr.Zero;
            try
            {
                if (GetNamedPipeServerProcessId(handle, out uint pid) && pid > 0)
                    serverPid = (int)pid;

                uint lengthNeeded;
                securityDescriptor = Marshal.AllocHGlobal(65536);
                uint secInfo = ownerSecurityInformation | daclSecurityInformation;
                int status = NtQuerySecurityObject(handle, secInfo,
                    securityDescriptor, 65536, out lengthNeeded);
                if (status != 0)
                {
                    secInfo = daclSecurityInformation;
                    status = NtQuerySecurityObject(handle, secInfo,
                        securityDescriptor, 65536, out lengthNeeded);
                }
                if (status != 0)
                {
                    Logger.Status(
                        $"Native pipe DACL query failed for {pipePath}: status={status}, error={Marshal.GetLastWin32Error()}",
                        "warn");
                    return null;
                }

                uint length;
                if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(
                        securityDescriptor, 1, secInfo,
                        out stringSecurityDescriptor, out length))
                {
                    Logger.Status(
                        $"Native pipe SDDL conversion failed for {pipePath}: error={Marshal.GetLastWin32Error()}",
                        "warn");
                    return null;
                }

                return stringSecurityDescriptor == IntPtr.Zero
                    ? null
                    : Marshal.PtrToStringUni(stringSecurityDescriptor);
            }
            finally
            {
                if (stringSecurityDescriptor != IntPtr.Zero)
                    LocalFree(stringSecurityDescriptor);
                if (securityDescriptor != IntPtr.Zero)
                    Marshal.FreeHGlobal(securityDescriptor);
                CloseHandle(handle);
            }
        }

        public static List<NamedPipeSecurityIssue> AnalyzePipes(List<NamedPipeInfo> pipes)
        {
            var issues = new List<NamedPipeSecurityIssue>();

            foreach (var pipe in pipes)
            {
                if (string.IsNullOrWhiteSpace(pipe.Sddl)) continue;

                RawSecurityDescriptor descriptor;
                try { descriptor = new RawSecurityDescriptor(pipe.Sddl); }
                catch { continue; }

                if (descriptor.DiscretionaryAcl == null) continue;

                var issue = new NamedPipeSecurityIssue(pipe.Name, pipe.Sddl, pipe.ServerPid)
                {
                    OwnerSid = descriptor.Owner?.Value ?? pipe.OwnerSid
                };

                foreach (GenericAce genericAce in descriptor.DiscretionaryAcl)
                {
                    if (!(genericAce is CommonAce ace)) continue;
                    if (ace.AceType != AceType.AccessAllowed) continue;

                    var sid = ace.SecurityIdentifier;
                    if (sid == null || !IsLowPrivSid(sid)) continue;

                    var rights = (FileSystemRights)ace.AccessMask;
                    bool isWrite = (rights & WriteMask) != 0;
                    bool isCreateInstance = (ace.AccessMask & FileCreatePipeInstance) != 0;

                    // Named-pipe instance creation / squatting signal: an unprivileged
                    // principal can create a new instance of this pipe (or pre-create it).
                    if (isCreateInstance)
                    {
                        issue.CreateInstanceAces.Add(new PipeAce
                        {
                            Principal = ResolveSid(sid),
                            Sid = sid.Value,
                            Rights = DescribeRights(ace.AccessMask),
                            IsCreateInstance = true,
                            IsWrite = isWrite
                        });
                    }

                    if (!isWrite) continue;

                    issue.LowPrivAces.Add(new PipeAce
                    {
                        Principal = ResolveSid(sid),
                        Sid = sid.Value,
                        Rights = DescribeRights(ace.AccessMask),
                        IsWrite = true
                    });
                }

                if (issue.LowPrivAces.Count > 0 || issue.CreateInstanceAces.Count > 0)
                    issues.Add(issue);
            }

            return issues;
        }

        public static void AttachProcessOwners(List<NamedPipeSecurityIssue> issues)
        {
            if (issues.Count == 0) return;

            var procById = new Dictionary<int, Process>();
            var allProcs = new List<Process>();
            try
            {
                foreach (var proc in Process.GetProcesses())
                {
                    allProcs.Add(proc);
                    procById[proc.Id] = proc;
                }
            }
            catch { }

            try
            {
                // 1. Direct server PID resolution via GetNamedPipeServerProcessId + pipe object owner
                foreach (var issue in issues)
                {
                    if (issue.ServerPid <= 0) continue;

                    string procName = $"pid:{issue.ServerPid}";
                    if (procById.TryGetValue(issue.ServerPid, out var p))
                    {
                        try { procName = p.ProcessName; } catch { }
                    }

                    string userSid = GetProcessOwnerSid(issue.ServerPid);
                    string userName = !string.IsNullOrEmpty(userSid) ? ResolveSidString(userSid) : "";

                    if (string.IsNullOrEmpty(userSid) && !string.IsNullOrEmpty(issue.OwnerSid) &&
                        PrivilegedSids.Contains(issue.OwnerSid))
                    {
                        userSid = issue.OwnerSid;
                        userName = ResolveSidString(userSid);
                    }

                    bool isHigh = IsHighPrivilegeAccount(userSid, userName);
                    if (!issue.ServerProcesses.Exists(sp => sp.Pid == issue.ServerPid))
                    {
                        issue.ServerProcesses.Add(new PipeProcessInfo
                        {
                            Pid = issue.ServerPid,
                            ProcessName = procName,
                            UserName = userName,
                            UserSid = userSid,
                            IsHighPrivilege = isHigh
                        });
                    }
                }

                // 2. Heuristic process-name fallback for pipes whose PID was not obtained
                var issueByName = new Dictionary<string, NamedPipeSecurityIssue>(StringComparer.OrdinalIgnoreCase);
                foreach (var issue in issues)
                {
                    if (issue.ServerProcesses.Count == 0)
                        issueByName[issue.Name.ToLowerInvariant()] = issue;
                }

                if (issueByName.Count > 0)
                {
                    foreach (var proc in allProcs)
                    {
                        try
                        {
                            string procName = proc.ProcessName;
                            string procLower = procName.ToLowerInvariant();
                            foreach (var kvp in issueByName)
                            {
                                string pipeLower = kvp.Key;
                                if (pipeLower.Contains(procLower) ||
                                    procLower.Contains(pipeLower.Split(new[] { '\\', '/', '-' })[0]))
                                {
                                    string userSid = GetProcessOwnerSid(proc.Id);
                                    string userName = !string.IsNullOrEmpty(userSid) ? ResolveSidString(userSid) : "";
                                    bool isHigh = IsHighPrivilegeAccount(userSid, userName);
                                    var existing = kvp.Value.ServerProcesses;
                                    if (!existing.Exists(sp => sp.Pid == proc.Id))
                                    {
                                        existing.Add(new PipeProcessInfo
                                        {
                                            Pid = proc.Id,
                                            ProcessName = procName,
                                            UserName = userName,
                                            UserSid = userSid,
                                            IsHighPrivilege = isHigh
                                        });
                                    }
                                }
                            }
                        }
                        catch { }
                    }
                }
            }
            finally
            {
                foreach (var proc in allProcs)
                {
                    try { proc.Dispose(); } catch { }
                }
            }

            // 3. For well-known SYSTEM pipes, mark as privileged even without process match
            string[] knownSystemPipes = { "spoolss", "efsrpc", "lsarpc", "samr", "netlogon",
                "srvsvc", "wkssvc", "browser", "atsvc", "eventlog", "winreg", "ntsvcs",
                "svcctl", "plugplay", "trkwks" };

            foreach (var issue in issues)
            {
                if (issue.ServerProcesses.Count > 0) continue;
                string lower = issue.Name.ToLowerInvariant();
                foreach (string known in knownSystemPipes)
                {
                    if (lower == known || lower.Contains(known))
                    {
                        issue.ServerProcesses.Add(new PipeProcessInfo
                        {
                            Pid = 0,
                            ProcessName = "SYSTEM (inferred)",
                            UserName = "NT AUTHORITY\\SYSTEM",
                            UserSid = "S-1-5-18",
                            IsHighPrivilege = true
                        });
                        break;
                    }
                }
            }
        }

        private static bool IsLowPrivSid(SecurityIdentifier sid)
        {
            if (LowPrivSids.Contains(sid.Value)) return true;
            string name = ResolveSid(sid);
            if (string.IsNullOrEmpty(name)) return false;
            string upper = name.ToUpperInvariant();
            return upper.Contains("EVERYONE") || upper.Contains("AUTHENTICATED USERS") ||
                   upper.Contains("USERS") || upper.Contains("INTERACTIVE") ||
                   upper.Contains("ANONYMOUS") || upper.Contains("NETWORK");
        }

        private static bool IsHighPrivilegeAccount(string sid, string userName)
        {
            if (!string.IsNullOrEmpty(sid))
            {
                if (PrivilegedSids.Contains(sid)) return true;
                if (sid.StartsWith("S-1-5-80-", StringComparison.OrdinalIgnoreCase)) return true;
            }
            if (!string.IsNullOrEmpty(userName))
            {
                string u = userName.ToUpperInvariant();
                if (u.Contains("SYSTEM") || u.Contains("LOCAL SERVICE") || u.Contains("NETWORK SERVICE"))
                    return true;
                if (u.StartsWith("NT SERVICE\\", StringComparison.Ordinal)) return true;
            }
            return false;
        }

        private static string ResolveSid(SecurityIdentifier sid)
        {
            try { return sid.Translate(typeof(NTAccount)).Value; }
            catch { return sid.Value; }
        }

        private static string DescribeRights(int accessMask)
        {
            var rights = (FileSystemRights)accessMask;
            var labels = new List<string>();
            if ((rights & FileSystemRights.FullControl) == FileSystemRights.FullControl) return "FullControl";
            if ((rights & FileSystemRights.Modify) == FileSystemRights.Modify) labels.Add("Modify");
            if ((rights & FileSystemRights.Write) == FileSystemRights.Write) labels.Add("Write");
            if ((rights & FileSystemRights.WriteData) == FileSystemRights.WriteData && !labels.Contains("Write")) labels.Add("WriteData");
            // 0x0004 is AppendData on files but FILE_CREATE_PIPE_INSTANCE on named pipes.
            if ((accessMask & FileCreatePipeInstance) != 0) labels.Add("CreatePipeInstance");
            if ((rights & FileSystemRights.ChangePermissions) == FileSystemRights.ChangePermissions) labels.Add("ChangePerm");
            if ((rights & FileSystemRights.TakeOwnership) == FileSystemRights.TakeOwnership) labels.Add("TakeOwnership");
            if ((rights & FileSystemRights.Delete) == FileSystemRights.Delete) labels.Add("Delete");
            return labels.Count > 0 ? string.Join("|", labels) : $"0x{accessMask:x}";
        }

        private static string ResolveSidString(string sidValue)
        {
            if (string.IsNullOrEmpty(sidValue)) return "";
            try { return ResolveSid(new SecurityIdentifier(sidValue)); }
            catch { return sidValue; }
        }

        private static string GetProcessOwnerSid(int pid)
        {
            const uint processQueryLimitedInformation = 0x1000;
            const uint tokenQuery = 0x0008;
            IntPtr procHandle = IntPtr.Zero;
            IntPtr tokenHandle = IntPtr.Zero;
            try
            {
                procHandle = OpenProcess(processQueryLimitedInformation, false, pid);
                if (procHandle == IntPtr.Zero) return "";
                if (!OpenProcessToken(procHandle, tokenQuery, out tokenHandle) || tokenHandle == IntPtr.Zero)
                    return "";
                using (var id = new WindowsIdentity(tokenHandle))
                {
                    return id.User?.Value ?? "";
                }
            }
            catch { return ""; }
            finally
            {
                if (tokenHandle != IntPtr.Zero) CloseHandle(tokenHandle);
                if (procHandle != IntPtr.Zero) CloseHandle(procHandle);
            }
        }
    }
}
