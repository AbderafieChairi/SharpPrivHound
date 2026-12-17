using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    public class EventsUserCollector : ICollector
    {
        public string Name => "EventsAndUsers";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        private const int MaxEvents = 500;
        private const int MaxUsers = 500;
        private const int MaxSessions = 500;

        [StructLayout(LayoutKind.Sequential)]
        private struct WtsSessionInfoEx
        {
            public int ExecEnvId;
            public int State;
            public int SessionId;
            [MarshalAs(UnmanagedType.LPStr)] public string SessionName;
            [MarshalAs(UnmanagedType.LPStr)] public string HostName;
            [MarshalAs(UnmanagedType.LPStr)] public string UserName;
            [MarshalAs(UnmanagedType.LPStr)] public string DomainName;
            [MarshalAs(UnmanagedType.LPStr)] public string FarmName;
        }

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern IntPtr WTSOpenServer(string serverName);

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern int WTSEnumerateSessionsEx(
            IntPtr server,
            ref int level,
            int filter,
            ref IntPtr sessionInfo,
            ref int count);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSCloseServer(IntPtr server);

        [DllImport("wtsapi32.dll", EntryPoint = "WTSFreeMemoryExA")]
        private static extern bool WTSFreeMemoryEx(int type, IntPtr memory, int entries);

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSQuerySessionInformation(
            IntPtr server,
            uint sessionId,
            int classId,
            out IntPtr buffer,
            out uint bytes);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr memory);

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Checking events, users, sessions, groups, password policy, and profile/hive exposure...", "info");
            int count = 0;
            count += CheckLocalUsersAndProfiles(graph);
            count += CheckLocalGroupsAndPasswordPolicy(graph);
            count += CheckWtsSessions(graph);
            count += CheckLogonSessions(graph);
            count += CheckEvents(graph);
            count += CheckRegistryHiveAndProfileExposure(graph);

            Logger.Status($"Found {count} event/user inventory item(s)",
                count > 0 ? "finding" : "info");
        }

        private int CheckLocalUsersAndProfiles(GraphBuilder graph)
        {
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            try
            {
                using (var searcher = new ManagementObjectSearcher(
                    @"root\cimv2",
                    "SELECT * FROM Win32_UserAccount WHERE LocalAccount = TRUE"))
                using (ManagementObjectCollection users = searcher.Get())
                {
                    foreach (ManagementObject user in users)
                    {
                        if (count >= MaxUsers) break;
                        string name = user["Name"]?.ToString();
                        string sid = user["SID"]?.ToString();
                        if (string.IsNullOrEmpty(name)) continue;

                        bool disabled = Convert.ToBoolean(user["Disabled"] ?? false);
                        bool locked = Convert.ToBoolean(user["Lockout"] ?? false);
                        bool passwordChangeable =
                            Convert.ToBoolean(user["PasswordChangeable"] ?? false);
                        bool passwordExpires =
                            Convert.ToBoolean(user["PasswordExpires"] ?? false);
                        bool passwordRequired =
                            Convert.ToBoolean(user["PasswordRequired"] ?? false);

                        string nodeId = graph.NewId("localuser", sid ?? name);
                        graph.AddNode(nodeId, new[] { "PHLocalUser" },
                            new Dictionary<string, object>
                            {
                                { "name", $"USER:{name}@{graph.Hostname}" },
                                { "username", name },
                                { "sid", sid },
                                { "disabled", disabled },
                                { "locked_out", locked },
                                { "password_changeable", passwordChangeable },
                                { "password_expires", passwordExpires },
                                { "password_required", passwordRequired },
                                { "hostname", graph.Hostname }
                            });
                        graph.AddEdge(currentUserId, nodeId, "PHCanObserveLocalUser");

                        if (disabled || locked)
                        {
                            graph.AddFinding("LocalUserState", disabled ? "LOW" : "MEDIUM",
                                $"Local user '{name}' state: " +
                                (disabled ? "disabled" : "") +
                                (disabled && locked ? ", " : "") +
                                (locked ? "locked" : ""),
                                "Review account state before considering it usable.");
                        }
                        count++;
                    }
                }

                using (var profileSearcher = new ManagementObjectSearcher(
                    @"root\cimv2",
                    "SELECT * FROM Win32_UserProfile"))
                using (ManagementObjectCollection profiles = profileSearcher.Get())
                {
                    foreach (ManagementObject profile in profiles)
                    {
                        if (count >= MaxUsers) break;
                        string sid = profile["SID"]?.ToString();
                        string path = profile["LocalPath"]?.ToString();
                        bool loaded = Convert.ToBoolean(profile["Loaded"] ?? false);
                        bool special = Convert.ToBoolean(profile["Special"] ?? false);
                        if (string.IsNullOrEmpty(sid) || special) continue;

                        string accountName = SidToName(sid);
                        if (string.IsNullOrEmpty(accountName)) continue;

                        string nodeId = graph.NewId("profile", sid);
                        graph.AddNode(nodeId, new[] { "PHUserProfile" },
                            new Dictionary<string, object>
                            {
                                { "name", $"PROFILE:{accountName}@{graph.Hostname}" },
                                { "account", accountName },
                                { "sid", sid },
                                { "profile_path", path },
                                { "loaded", loaded },
                                { "ever_logged", true },
                                { "hostname", graph.Hostname }
                            });
                        graph.AddEdge(currentUserId, nodeId,
                            loaded ? "PHCanObserveLoadedProfile" : "PHCanObserveEverLoggedProfile");
                        graph.AddFinding("UserProfile", loaded ? "MEDIUM" : "LOW",
                            $"User profile for '{accountName}'" +
                            (loaded ? " is currently loaded" : " was previously used"),
                            "Review profile ACLs and sensitive files before reuse.");
                        count++;
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Local user/profile inventory failed: {ex.Message}", "warn");
            }
            return count;
        }

        private int CheckLocalGroupsAndPasswordPolicy(GraphBuilder graph)
        {
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            try
            {
                foreach (string groupName in new[] { "Administrators", "Remote Desktop Users", "Backup Operators", "Users" })
                {
                    foreach (string line in RunCommand("net.exe",
                        "localgroup \"" + groupName + "\""))
                    {
                        if (!line.Trim().StartsWith("*") &&
                            !line.Contains("\\"))
                            continue;

                        string member = line.Trim().TrimStart('*');
                        if (member.Length == 0) continue;

                        string nodeId = graph.NewId("localgroup",
                            $"{groupName}|{member}");
                        graph.AddNode(nodeId, new[] { "PHLocalGroupMembership" },
                            new Dictionary<string, object>
                            {
                                { "name", $"GROUP:{groupName}:{member}@{graph.Hostname}" },
                                { "group", groupName },
                                { "member", member },
                                { "hostname", graph.Hostname }
                            });
                        graph.AddEdge(currentUserId, nodeId, "PHCanObserveGroupMembership");
                        graph.AddFinding("LocalGroupMembership", "LOW",
                            $"Local group '{groupName}' contains '{member}'",
                            "Review the member for elevated or remote-access rights.");
                        count++;
                        if (count >= 250) break;
                    }
                    if (count >= 250) break;
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Local group inventory failed: {ex.Message}", "warn");
            }

            var policyLines = RunCommand("net.exe", "accounts");
            if (policyLines.Count > 0)
            {
                string policyText = string.Join(" | ", policyLines);
                string nodeId = graph.NewId("passwordpolicy", "local");
                graph.AddNode(nodeId, new[] { "PHPasswordPolicy" },
                    new Dictionary<string, object>
                    {
                        { "name", $"PASSWORDPOLICY:{graph.Hostname}" },
                        { "policy_summary", policyText },
                        { "hostname", graph.Hostname }
                    });
                graph.AddEdge(currentUserId, nodeId, "PHHasPasswordPolicy");
                count++;
            }

            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Control\Lsa"))
                {
                    if (key != null)
                    {
                        object limitBlank = key.GetValue("LimitBlankPasswordUse");
                        if (limitBlank != null)
                        {
                            string nodeId = graph.NewId("lacpolicy", "LimitBlankPasswordUse");
                            graph.AddNode(nodeId, new[] { "PHLsaPolicy" },
                                new Dictionary<string, object>
                                {
                                    { "name", $"LSA:LimitBlankPasswordUse@{graph.Hostname}" },
                                    { "setting", "LimitBlankPasswordUse" },
                                    { "value", limitBlank.ToString() },
                                    { "hostname", graph.Hostname }
                                });
                            graph.AddEdge(currentUserId, nodeId, "PHHasLSAPolicy");
                            count++;
                        }
                    }
                }
            }
            catch { }
            return count;
        }

        private int CheckWtsSessions(GraphBuilder graph)
        {
            int count = 0;
            IntPtr server = IntPtr.Zero;
            IntPtr sessionPointer = IntPtr.Zero;
            try
            {
                server = WTSOpenServer("localhost");
                if (server == IntPtr.Zero) return 0;

                int level = 1;
                int sessionCount = 0;
                int result = WTSEnumerateSessionsEx(
                    server, ref level, 0, ref sessionPointer, ref sessionCount);
                if (result == 0 || sessionPointer == IntPtr.Zero ||
                    sessionCount <= 0)
                    return 0;

                int size = Marshal.SizeOf(typeof(WtsSessionInfoEx));
                Int64 current = sessionPointer.ToInt64();
                string currentUserId = graph.NewId("user", Environment.UserName);

                for (int i = 0; i < sessionCount && i < MaxSessions; i++)
                {
                    WtsSessionInfoEx session =
                        (WtsSessionInfoEx)Marshal.PtrToStructure(
                            new IntPtr(current), typeof(WtsSessionInfoEx));
                    current += size;
                    if (string.IsNullOrEmpty(session.UserName)) continue;

                    string account = session.DomainName + "\\" + session.UserName;
                    string nodeId = graph.NewId("wtssession",
                        $"{session.SessionId}|{session.UserName}|{session.State}");
                    graph.AddNode(nodeId, new[] { "PHWTSSession", "PHRDPSession" },
                        new Dictionary<string, object>
                        {
                            { "name", $"SESSION:{account}@{graph.Hostname}" },
                            { "session_id", session.SessionId },
                            { "session_name", session.SessionName },
                            { "account", account },
                            { "domain", session.DomainName },
                            { "username", session.UserName },
                            { "state", session.State },
                            { "hostname", graph.Hostname }
                        });
                    graph.AddEdge(currentUserId, nodeId, "PHCanObserveWTSSession");

                    if (session.State == 0 || session.State == 4)
                    {
                        graph.AddFinding("ActiveRDPSession", "MEDIUM",
                            $"RDP/WTS session observed for '{account}'",
                            "Review active or disconnected sessions for token/LSASS reuse risk.");
                    }
                    count++;
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"WTS/RDP session inventory failed: {ex.Message}", "warn");
            }
            finally
            {
                if (sessionPointer != IntPtr.Zero)
                    WTSFreeMemory(sessionPointer);
                if (server != IntPtr.Zero)
                    WTSCloseServer(server);
            }
            return count;
        }

        private int CheckLogonSessions(GraphBuilder graph)
        {
            int count = 0;
            try
            {
                using (var searcher = new ManagementObjectSearcher(
                    @"root\cimv2",
                    "SELECT * FROM Win32_LogonSession"))
                using (ManagementObjectCollection sessions = searcher.Get())
                {
                    foreach (ManagementObject session in sessions)
                    {
                        if (count >= MaxSessions) break;
                        string logonId = session["LogonId"]?.ToString();
                        string logonType = session["LogonType"]?.ToString();
                        string startTime = session["StartTime"]?.ToString();
                        if (string.IsNullOrEmpty(logonId)) continue;

                        string nodeId = graph.NewId("logonsession", logonId);
                        graph.AddNode(nodeId, new[] { "PHLogonSession" },
                            new Dictionary<string, object>
                            {
                                { "name", $"LOGON:{logonId}@{graph.Hostname}" },
                                { "logon_id", logonId },
                                { "logon_type", logonType },
                                { "start_time", startTime },
                                { "hostname", graph.Hostname }
                            });
                        graph.AddEdge(graph.NewId("user", Environment.UserName),
                            nodeId, "PHCanObserveLogonSession");
                        count++;
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Logon-session inventory failed: {ex.Message}", "warn");
            }
            return count;
        }

        private int CheckEvents(GraphBuilder graph)
        {
            int count = 0;
            var queries = new[]
            {
                new KeyValuePair<string, string>("System",
                    "*[System[(EventID=6005 or EventID=6006 or EventID=6008 or EventID=1074)]]"),
                new KeyValuePair<string, string>("Security",
                    "*[System[(EventID=4624 or EventID=4648 or EventID=4688)]]"),
                new KeyValuePair<string, string>("Microsoft-Windows-PowerShell/Operational",
                    "*[System[(EventID=4104)]]")
            };
            string currentUserId = graph.NewId("user", Environment.UserName);

            foreach (KeyValuePair<string, string> query in queries)
            {
                try
                {
                    var eventQuery = new EventLogQuery(query.Key,
                        PathType.LogName, query.Value);
                    using (var reader = new EventLogReader(eventQuery))
                    {
                        EventRecord record;
                        int seen = 0;
                        while ((record = reader.ReadEvent()) != null)
                        {
                            using (record)
                            {
                                if (++seen > MaxEvents / 3) break;
                                if (count >= MaxEvents) break;

                                string account = "";
                                string process = "";
                                string scriptIndicator = "";
                                try
                                {
                                    if (record.Id == 4688)
                                    {
                                        process = GetXmlProperty(record, "NewProcessName");
                                        account = GetXmlProperty(record, "SubjectUserName");
                                    }
                                    else if (record.Id == 4624)
                                    {
                                        account = GetXmlProperty(record, "TargetUserName");
                                    }
                                    else if (record.Id == 4648)
                                    {
                                        account = GetXmlProperty(record, "SubjectUserName");
                                        process = GetXmlProperty(record, "ProcessName");
                                    }
                                    else if (record.Id == 4104)
                                    {
                                        scriptIndicator = GetScriptIndicator(record);
                                    }
                                }
                                catch { }

                                string nodeId = graph.NewId("event",
                                    $"{query.Key}|{record.Id}|{record.RecordId}|{record.TimeCreated}");
                                graph.AddNode(nodeId, new[] { "PHWindowsEvent" },
                                    new Dictionary<string, object>
                                    {
                                        { "name", $"EVENT:{query.Key}:{record.Id}@{graph.Hostname}" },
                                        { "log", query.Key },
                                        { "event_id", record.Id },
                                        { "record_id", record.RecordId },
                                        { "time_created", record.TimeCreated?.ToUniversalTime().ToString("o") },
                                        { "account", account },
                                        { "process", process },
                                        { "script_indicator", scriptIndicator },
                                        { "hostname", graph.Hostname }
                                    });
                                graph.AddEdge(currentUserId, nodeId, "PHCanObserveEvent");

                                if (record.Id == 6005)
                                    graph.AddFinding("PowerOnEvent", "LOW",
                                        "System startup event 6005 observed", "Review boot timeline.");
                                else if (record.Id == 6006 || record.Id == 6008)
                                    graph.AddFinding("PowerOffEvent", "LOW",
                                        $"System shutdown/event {record.Id} observed",
                                        "Review shutdown/crash timeline.");
                                else if (record.Id == 1074)
                                    graph.AddFinding("ShutdownInitiation", "LOW",
                                        "System shutdown/restart initiation event 1074 observed",
                                        "Review initiating process and account.");
                                else if (record.Id == 4688)
                                    graph.AddFinding("ProcessCreation", "LOW",
                                        $"Process creation event 4688 observed" +
                                        (string.IsNullOrEmpty(process) ? "" : ": " + process),
                                        "Correlate process, account, parent, and network activity.");
                                else if (record.Id == 4648)
                                    graph.AddFinding("ExplicitCredentialEvent", "MEDIUM",
                                        "Explicit credential event 4648 observed",
                                        "Review process/account context for credential use.");
                                else if (record.Id == 4104)
                                    graph.AddFinding("PowerShellScriptBlock", "LOW",
                                        "PowerShell script-block event 4104 observed; script content omitted",
                                        "Review script-block logs through an authorized forensic workflow.");
                                count++;
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    Logger.Status($"Event inventory unavailable for {query.Key}: {ex.Message}", "warn");
                }
            }
            return count;
        }

        private int CheckRegistryHiveAndProfileExposure(GraphBuilder graph)
        {
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemRoot = Environment.GetEnvironmentVariable("SystemRoot");
            if (!string.IsNullOrEmpty(systemRoot))
            {
                foreach (string hiveName in new[] { "SAM", "SECURITY", "SYSTEM" })
                {
                    foreach (string path in new[]
                    {
                        Path.Combine(systemRoot, @"repair", hiveName),
                        Path.Combine(systemRoot, @"System32\config\RegBack", hiveName),
                        Path.Combine(systemRoot, @"System32\config", hiveName)
                    })
                    {
                        if (!File.Exists(path)) continue;
                        bool readable = false;
                        try
                        {
                            using (File.OpenRead(path)) { readable = true; }
                        }
                        catch { }
                        if (!readable) continue;

                        string nodeId = graph.NewId("registryhive", path);
                        graph.AddNode(nodeId, new[] { "PHRegistryHiveBackup" },
                            new Dictionary<string, object>
                            {
                                { "name", $"HIVE:{hiveName}@{graph.Hostname}" },
                                { "hive", hiveName },
                                { "file_path", path },
                                { "readable", true },
                                { "hostname", graph.Hostname }
                            });
                        graph.AddEdge(currentUserId, nodeId, "PHCanReadRegistryHive");
                        graph.AddFinding("RegistryHiveExposure", "HIGH",
                            $"Readable registry hive exposure: {path}",
                            "Review offline hash/extraction prerequisites and access context.");
                        count++;
                    }
                }
            }

            string drive = Environment.GetEnvironmentVariable("SystemDrive") ?? "C:";
            string usersRoot = Path.Combine(drive, "Users");
            if (Directory.Exists(usersRoot))
            {
                foreach (string profile in Directory.GetDirectories(usersRoot))
                {
                    string desktop = Path.Combine(profile, "Desktop");
                    string documents = Path.Combine(profile, "Documents");
                    foreach (string folder in new[] { desktop, documents })
                    {
                        if (!Directory.Exists(folder)) continue;
                        string nodeId = graph.NewId("homefolder", folder);
                        graph.AddNode(nodeId, new[] { "PHUserProfile" },
                            new Dictionary<string, object>
                            {
                                { "name", $"HOME:{Path.GetFileName(profile)}:{Path.GetFileName(folder)}@{graph.Hostname}" },
                                { "profile_path", profile },
                                { "folder", folder },
                                { "hostname", graph.Hostname }
                            });
                        graph.AddEdge(currentUserId, nodeId, "PHCanObserveHomeFolder");
                        count++;
                    }
                }
            }
            return count;
        }

        private static string GetXmlProperty(EventRecord record, string name)
        {
            string xml = record.ToXml();
            int start = xml.IndexOf("<Data Name=\"" + name + "\">",
                StringComparison.OrdinalIgnoreCase);
            if (start < 0) return "";
            start = xml.IndexOf('>', start);
            if (start < 0) return "";
            int end = xml.IndexOf("</Data>", start, StringComparison.OrdinalIgnoreCase);
            if (end < 0) return "";
            return xml.Substring(start + 1, end - start - 1);
        }

        private static string GetScriptIndicator(EventRecord record)
        {
            string xml = record.ToXml();
            int scriptBlockLength = xml.Length;
            bool hasCredentialKeyword =
                xml.IndexOf("password", StringComparison.OrdinalIgnoreCase) >= 0 ||
                xml.IndexOf("token", StringComparison.OrdinalIgnoreCase) >= 0 ||
                xml.IndexOf("credential", StringComparison.OrdinalIgnoreCase) >= 0 ||
                xml.IndexOf("convertto-securestring",
                    StringComparison.OrdinalIgnoreCase) >= 0;
            return $"xml_length={scriptBlockLength};credential_keyword={hasCredentialKeyword}";
        }

        private static string SidToName(string sid)
        {
            try
            {
                return new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value;
            }
            catch
            {
                return null;
            }
        }

        private static List<string> RunCommand(string fileName, string arguments)
        {
            var lines = new List<string>();
            try
            {
                var process = new Process
                {
                    StartInfo = new ProcessStartInfo
                    {
                        FileName = fileName,
                        Arguments = arguments,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    }
                };
                process.Start();
                lines.AddRange((process.StandardOutput.ReadToEnd() ?? "").Split(
                    new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries));
                process.WaitForExit(10000);
            }
            catch { }
            return lines;
        }
    }
}
