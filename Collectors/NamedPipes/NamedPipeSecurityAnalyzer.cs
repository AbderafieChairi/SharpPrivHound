using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors.NamedPipes
{
    internal static class NamedPipeSecurityAnalyzer
    {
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

                    try
                    {
                        var security = File.GetAccessControl(pipePath);
                        string sddl = security.GetSecurityDescriptorSddlForm(AccessControlSections.All);
                        if (!string.IsNullOrEmpty(sddl))
                            result.Add(new NamedPipeInfo(pipeName, sddl));
                    }
                    catch { }
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Error enumerating pipes: {ex.Message}", "warn");
            }
            return result;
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

                var issue = new NamedPipeSecurityIssue(pipe.Name, pipe.Sddl);

                foreach (GenericAce genericAce in descriptor.DiscretionaryAcl)
                {
                    if (!(genericAce is CommonAce ace)) continue;
                    if (ace.AceType != AceType.AccessAllowed) continue;

                    var sid = ace.SecurityIdentifier;
                    if (sid == null || !IsLowPrivSid(sid)) continue;

                    var rights = (FileSystemRights)ace.AccessMask;
                    bool isWrite = (rights & WriteMask) != 0;
                    if (!isWrite) continue;

                    issue.LowPrivAces.Add(new PipeAce
                    {
                        Principal = ResolveSid(sid),
                        Sid = sid.Value,
                        Rights = DescribeRights(ace.AccessMask),
                        IsWrite = true
                    });
                }

                if (issue.LowPrivAces.Count > 0)
                    issues.Add(issue);
            }

            return issues;
        }

        public static void AttachProcessOwners(List<NamedPipeSecurityIssue> issues)
        {
            if (issues.Count == 0) return;

            var issueByName = new Dictionary<string, NamedPipeSecurityIssue>(StringComparer.OrdinalIgnoreCase);
            foreach (var issue in issues)
                issueByName[issue.Name.ToLowerInvariant()] = issue;

            try
            {
                foreach (var proc in Process.GetProcesses())
                {
                    try
                    {
                        string procPath = proc.MainModule?.FileName;
                        if (string.IsNullOrEmpty(procPath)) continue;

                        string procName = proc.ProcessName;
                        string userName = GetProcessOwner(proc.Id);
                        string userSid = GetProcessOwnerSid(proc.Id);
                        bool isHigh = IsHighPrivilegeAccount(userSid, userName);

                        foreach (var kvp in issueByName)
                        {
                            string pipeLower = kvp.Key;
                            if (pipeLower.Contains(procName.ToLowerInvariant()) ||
                                procName.ToLowerInvariant().Contains(pipeLower.Split(new[] { '\\', '/', '-' })[0]))
                            {
                                var existing = kvp.Value.ServerProcesses;
                                if (!existing.Exists(p => p.Pid == proc.Id))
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
                    finally
                    {
                        try { proc.Dispose(); } catch { }
                    }
                }
            }
            catch { }

            // For well-known SYSTEM pipes, mark as privileged even without process match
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
            if ((rights & FileSystemRights.AppendData) == FileSystemRights.AppendData) labels.Add("AppendData");
            if ((rights & FileSystemRights.ChangePermissions) == FileSystemRights.ChangePermissions) labels.Add("ChangePerm");
            if ((rights & FileSystemRights.TakeOwnership) == FileSystemRights.TakeOwnership) labels.Add("TakeOwnership");
            if ((rights & FileSystemRights.Delete) == FileSystemRights.Delete) labels.Add("Delete");
            return labels.Count > 0 ? string.Join("|", labels) : $"0x{accessMask:x}";
        }

        private static string GetProcessOwner(int pid)
        {
            try
            {
                var proc = new Process
                {
                    StartInfo = new ProcessStartInfo
                    {
                        FileName = "powershell.exe",
                        Arguments = $"-NoProfile -Command \"(Get-CimInstance Win32_Process -Filter 'ProcessId={pid}' | Invoke-CimMethod -MethodName GetOwner).User\"",
                        RedirectStandardOutput = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    }
                };
                proc.Start();
                string result = proc.StandardOutput.ReadToEnd().Trim();
                proc.WaitForExit();
                return string.IsNullOrEmpty(result) ? "" : result;
            }
            catch { return ""; }
        }

        private static string GetProcessOwnerSid(int pid)
        {
            try
            {
                var proc = new Process
                {
                    StartInfo = new ProcessStartInfo
                    {
                        FileName = "powershell.exe",
                        Arguments = $"-NoProfile -Command \"try {{ $p = Get-CimInstance Win32_Process -Filter 'ProcessId={pid}'; $o = $p | Invoke-CimMethod -MethodName GetOwner; if ($o.Domain -and $o.User) {{ (New-Object System.Security.Principal.NTAccount($o.Domain, $o.User)).Translate([System.Security.Principal.SecurityIdentifier]).Value }} }} catch {{}}\"",
                        RedirectStandardOutput = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    }
                };
                proc.Start();
                string result = proc.StandardOutput.ReadToEnd().Trim();
                proc.WaitForExit();
                return string.IsNullOrEmpty(result) ? "" : result;
            }
            catch { return ""; }
        }
    }
}
