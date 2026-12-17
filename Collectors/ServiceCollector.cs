using System;
using System.Collections.Generic;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    /// <summary>
    /// Covers checks 1-3 and 29 from PrivHound.ps1:
    ///   1. Weak service permissions (SDDL canModify + writable binary)
    ///   2. Unquoted service paths
    ///   3. DLL hijacking via writable PATH dirs
    ///  29. Service recovery action writable binaries
    /// </summary>
    public class ServiceCollector : ICollector
    {
        public string Name => "Services";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        private readonly string[] _systemAccounts =
            { "SYSTEM", "LocalSystem", "NT AUTHORITY\\SYSTEM" };

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Checking weak service permissions...", "info");
            int count = 0;
            var services = GetAllServices();

            CheckWeakServicePermissions(graph, services, ref count);
            CheckUnquotedPaths(graph, services, ref count);
            CheckDLLHijacking(graph);
            CheckServiceRecoveryActions(graph, services);
            AttributeServicePrivsToLowPrivUsers(graph, services);
            AttributeWritableBinariesToUsers(graph, services);
        }

        // ── Per-user attribution ─────────────────────────────────────
        // List all local users; for every user that is NOT a local admin but
        // that holds some privilege over a service (directly by SID or via a
        // broad low-priv group in the service DACL), add a user node + edge.
        private static readonly HashSet<string> _broadLowPrivAliases =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { "BU", "AU", "IU", "SU", "WD", "AN", "LG" }; // Users, Auth Users, Interactive, Service, Everyone, Anonymous, Logon

        private void AttributeServicePrivsToLowPrivUsers(GraphBuilder graph, List<ServiceInfo> services)
        {
            Logger.Status("Attributing service privileges to low-privilege local users...", "info");

            var localUsers = LocalAccountHelper.GetLocalUsers();
            var lowPrivUsers = localUsers.FindAll(u => !u.IsAdmin);
            if (lowPrivUsers.Count == 0)
            {
                Logger.Status("No non-admin local users to attribute service privileges to.", "info");
                return;
            }

            int count = 0;
            string systemNodeId = graph.NewId("target", "SYSTEM");

            foreach (var svc in services)
            {
                string sddl = GetServiceSddl(svc.Name);
                if (string.IsNullOrEmpty(sddl)) continue;

                // Parse allow ACEs: (A;flags;rights;object;inherit;principal)
                foreach (Match ace in Regex.Matches(sddl, @"\(A;[^;]*;([A-Za-z]*);[^;]*;[^;]*;([^)]+)\)"))
                {
                    string rights = ace.Groups[1].Value;
                    string principal = ace.Groups[2].Value.Trim();
                    if (string.IsNullOrEmpty(rights)) continue;

                    var privEdges = GetServicePrivEdges(rights);
                    if (privEdges.Count == 0) continue; // query/read-only — nothing to graph

                    // Which non-admin users does this ACE actually grant to?
                    List<LocalAccountHelper.LocalUser> granted = null;

                    if (principal.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
                    {
                        var u = lowPrivUsers.Find(x =>
                            string.Equals(x.SID, principal, StringComparison.OrdinalIgnoreCase));
                        if (u != null) granted = new List<LocalAccountHelper.LocalUser> { u };
                        // A SID that resolves to an admin or to a group we can't expand → skip.
                    }
                    else if (_broadLowPrivAliases.Contains(principal))
                    {
                        // Broad group — every non-admin local user is a member.
                        granted = lowPrivUsers;
                    }
                    // Any other alias (BA/SY/PU/LA/...) is privileged or unexpandable → skip.

                    if (granted == null) continue;

                    foreach (var user in granted)
                    {
                        if (AddUserServicePrivilege(graph, user, svc, rights, privEdges, principal, systemNodeId))
                            count++;
                    }
                }
            }

            Logger.Status($"Attributed {count} low-priv user→service privilege edge(s).",
                count > 0 ? "finding" : "info");
        }

        // ── Cross-user writable service binaries ──────────────────────
        // For every service, check whether its on-disk binary is writable by a
        // non-admin local user OTHER than the service's own run account. Emits a
        // PHCanWriteServiceBinary edge user -> service (replace the binary => RunAs).
        // This generalizes the current-user binary check in
        // CheckWeakServicePermissions to every local user, via the file DACL.
        private void AttributeWritableBinariesToUsers(GraphBuilder graph, List<ServiceInfo> services)
        {
            Logger.Status("Checking service binaries writable by other local users...", "info");
            var lowPrivUsers = LocalAccountHelper.GetLocalUsers().FindAll(u => !u.IsAdmin);
            if (lowPrivUsers.Count == 0)
            {
                Logger.Status("No non-admin local users to attribute writable binaries to.", "info");
                return;
            }

            int count = 0;
            string systemNodeId = graph.NewId("target", "SYSTEM");

            foreach (var svc in services)
            {
                string bin = ExtractBinaryFromPathName(svc.PathName);
                if (string.IsNullOrEmpty(bin) || !File.Exists(bin)) continue;

                foreach (var w in AclHelpers.GetNonAdminWriters(bin, lowPrivUsers, svc.StartName))
                {
                    if (AddUserWritableBinary(graph, w.Item1, svc, bin, w.Item2, systemNodeId))
                        count++;
                }
            }

            Logger.Status($"Found {count} cross-user writable service binary edge(s).",
                count > 0 ? "finding" : "info");
        }

        private bool AddUserWritableBinary(GraphBuilder graph, LocalAccountHelper.LocalUser user,
            ServiceInfo svc, string bin, string via, string systemNodeId)
        {
            string userNodeId = graph.NewId("user", user.Name);
            graph.AddNode(userNodeId, new[] { "PHLocalUser" }, new Dictionary<string, object>
            {
                { "name", $"USER:{user.Name}@{graph.Hostname}" },
                { "username", user.Name },
                { "sid", user.SID },
                { "is_admin", false },
                { "hostname", graph.Hostname }
            });

            string svcNodeId = graph.NewId("service", svc.Name);
            graph.AddNode(svcNodeId, new[] { "PHService" }, new Dictionary<string, object>
            {
                { "name", $"SVC:{svc.Name}@{graph.Hostname}" },
                { "service_name", svc.Name },
                { "display_name", svc.DisplayName },
                { "start_name", svc.StartName },
                { "binary_path", svc.PathName },
                { "hostname", graph.Hostname }
            });

            if (IsSystemAccount(svc.StartName))
                graph.AddEdge(svcNodeId, systemNodeId, "PHRunsAs",
                    new Dictionary<string, object> { { "run_account", svc.StartName } });

            graph.AddEdge(userNodeId, svcNodeId, "PHCanWriteServiceBinary", new Dictionary<string, object>
            {
                { "binary", bin },
                { "granted_via", via },
                { "severity", "HIGH" },
                { "mitre", "T1574.010" }
            });

            graph.AddFinding("SvcBinCrossUser", "HIGH",
                $"Service '{svc.Name}' binary '{bin}' is writable by non-admin user '{user.Name}' (via {via})",
                $"As {user.Name}: replace {bin}, then (re)start {svc.Name}");
            return true;
        }

        // One granted service right that is worth graphing, as a specific edge.
        private struct ServicePrivEdge
        {
            public string Kind;      // e.g. PHCanChangeServiceConf
            public bool   IsHigh;    // true = service-takeover (config/DACL/owner/generic-write)
            public ServicePrivEdge(string kind, bool high) { Kind = kind; IsHigh = high; }
        }

        /// <summary>
        /// Map an SDDL rights mask to specific service-privilege edges:
        ///   DC            -> PHCanChangeServiceConf  (HIGH - repoint the binary)
        ///   WD/WO/GA/GW   -> PHCanWriteService       (HIGH - rewrite DACL/owner => takeover)
        ///   RP            -> PHCanStartService        (low)
        ///   WP            -> PHCanStopService         (low)
        /// CR (user-defined control) and pure query/read rights are ignored: CR is
        /// granted to broad groups on virtually every service, so graphing it would
        /// attribute every service to every non-admin user.
        /// </summary>
        private static List<ServicePrivEdge> GetServicePrivEdges(string rights)
        {
            var tokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i + 2 <= rights.Length; i += 2)
                tokens.Add(rights.Substring(i, 2));

            var edges = new List<ServicePrivEdge>();
            var seen  = new HashSet<string>();
            void Add(string kind, bool high) { if (seen.Add(kind)) edges.Add(new ServicePrivEdge(kind, high)); }

            if (tokens.Contains("DC")) Add("PHCanChangeServiceConf", true);
            if (tokens.Contains("WD") || tokens.Contains("WO") ||
                tokens.Contains("GA") || tokens.Contains("GW")) Add("PHCanWriteService", true);
            if (tokens.Contains("RP")) Add("PHCanStartService", false);
            if (tokens.Contains("WP")) Add("PHCanStopService", false);

            return edges;
        }

        private bool AddUserServicePrivilege(GraphBuilder graph, LocalAccountHelper.LocalUser user,
            ServiceInfo svc, string rights, List<ServicePrivEdge> privEdges, string viaPrincipal, string systemNodeId)
        {
            string userNodeId = graph.NewId("user", user.Name);
            graph.AddNode(userNodeId, new[] { "PHLocalUser" }, new Dictionary<string, object>
            {
                { "name", $"USER:{user.Name}@{graph.Hostname}" },
                { "username", user.Name },
                { "sid", user.SID },
                { "is_admin", false },
                { "hostname", graph.Hostname }
            });

            string svcNodeId = graph.NewId("service", svc.Name);
            graph.AddNode(svcNodeId, new[] { "PHService" }, new Dictionary<string, object>
            {
                { "name", $"SVC:{svc.Name}@{graph.Hostname}" },
                { "service_name", svc.Name },
                { "display_name", svc.DisplayName },
                { "start_name", svc.StartName },
                { "binary_path", svc.PathName },
                { "hostname", graph.Hostname }
            });

            if (IsSystemAccount(svc.StartName))
                graph.AddEdge(svcNodeId, systemNodeId, "PHRunsAs",
                    new Dictionary<string, object> { { "run_account", svc.StartName } });

            bool anyHigh = false;
            foreach (var pe in privEdges)
            {
                if (pe.IsHigh) anyHigh = true;
                graph.AddEdge(userNodeId, svcNodeId, pe.Kind, new Dictionary<string, object>
                {
                    { "rights", rights },
                    { "granted_via", viaPrincipal },
                    { "severity", pe.IsHigh ? "HIGH" : "LOW" },
                    { "mitre", pe.IsHigh ? "T1574.011" : "T1569.002" }
                });
            }

            // Only the takeover rights (change-config / write) warrant a finding;
            // start/stop edges are graphed but not reported as findings (too noisy).
            if (anyHigh)
            {
                graph.AddFinding("SvcUserPriv", "HIGH",
                    $"Non-admin user '{user.Name}' has config-control rights ({rights}) over service '{svc.Name}' via {viaPrincipal}",
                    $"As {user.Name}: sc config {svc.Name} binpath= \"cmd /c payload\"");
            }
            return true;
        }

        private string GetServiceSddl(string serviceName)
        {
            try
            {
                var proc = new System.Diagnostics.Process
                {
                    StartInfo = new System.Diagnostics.ProcessStartInfo
                    {
                        FileName = "sc.exe",
                        Arguments = $"sdshow {serviceName}",
                        RedirectStandardOutput = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    }
                };
                proc.Start();
                string sddl = proc.StandardOutput.ReadToEnd().Trim();
                proc.WaitForExit();
                return sddl;
            }
            catch { return null; }
        }

        // ── CHECK 1 ──────────────────────────────────────────────────
        private void CheckWeakServicePermissions(GraphBuilder graph, List<ServiceInfo> services, ref int count)
        {
            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemNodeId = graph.NewId("target", "SYSTEM");

            foreach (var svc in services)
            {
                bool canModify = CanModifyServiceSddl(svc.Name);
                bool binWritable = false;

                string bin = ExtractBinaryFromPathName(svc.PathName);
                if (!string.IsNullOrEmpty(bin) && File.Exists(bin))
                    binWritable = AclHelpers.TestWritableAcl(bin);

                if (!canModify && !binWritable) continue;

                bool isSystem = IsSystemAccount(svc.StartName);
                string nid = graph.NewId("service", svc.Name);
                graph.AddNode(nid, new[] { "PHService" }, new Dictionary<string, object>
                {
                    { "name", $"SVC:{svc.Name}@{graph.Hostname}" },
                    { "service_name", svc.Name },
                    { "display_name", svc.DisplayName },
                    { "start_name", svc.StartName },
                    { "binary_path", svc.PathName },
                    { "hostname", graph.Hostname },
                    { "can_modify", canModify },
                    { "bin_writable", binWritable }
                });

                if (isSystem)
                    graph.AddEdge(nid, systemNodeId, "PHRunsAs",
                        new Dictionary<string, object> { { "run_account", svc.StartName } });

                if (canModify)
                {
                    graph.AddEdge(currentUserId, nid, "PHCanModifyService",
                        new Dictionary<string, object> { { "technique", "sc config binpath" }, { "mitre", "T1574.011" } });
                    graph.AddFinding("SvcConfig", "HIGH", $"Modifiable service configuration for '{svc.Name}' (Check 32)", "sc config binpath= \"cmd.exe /c payload\"");
                    count++;
                }

                if (binWritable)
                {
                    graph.AddEdge(currentUserId, nid, "PHCanWriteServiceBinary",
                        new Dictionary<string, object> { { "technique", "Replace binary" }, { "mitre", "T1574.010" } });
                    graph.AddFinding("SvcBin", "HIGH", $"Writable service binary for '{svc.Name}': {bin} (Check 1)", "Replace binary with payload");
                    count++;
                }
            }

            Logger.Status($"Found {count} service permission issue(s)", count > 0 ? "finding" : "info");
        }

        // ── CHECK 2 ──────────────────────────────────────────────────
        private void CheckUnquotedPaths(GraphBuilder graph, List<ServiceInfo> services, ref int count)
        {
            Logger.Status("Checking unquoted service paths...", "info");
            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemNodeId = graph.NewId("target", "SYSTEM");

            foreach (var svc in services)
            {
                string path = svc.PathName;
                if (string.IsNullOrEmpty(path)) continue;
                if (path.StartsWith("\"")) continue;
                if (!path.Contains(" ")) continue;
                if (path.StartsWith(@"C:\Windows\system32\", StringComparison.OrdinalIgnoreCase)) continue;

                // Build up path tokens and find writable intermediate dir
                string build = "";
                string hijack = null;
                string[] parts = path.Split(' ');

                foreach (string part in parts)
                {
                    build = string.IsNullOrEmpty(build) ? part : build + " " + part;
                    if (Regex.IsMatch(build, "\\.exe$", RegexOptions.IgnoreCase)) break;

                    string dir = Path.GetDirectoryName(build);
                    if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir))
                    {
                        if (AclHelpers.TestWritableAcl(dir))
                        {
                            hijack = build + ".exe";
                            break;
                        }
                    }
                }

                if (hijack == null) continue;

                string nid = graph.NewId("unquoted", svc.Name);
                graph.AddNode(nid, new[] { "PHUnquotedPath" }, new Dictionary<string, object>
                {
                    { "name", $"UNQUOTED:{svc.Name}@{graph.Hostname}" },
                    { "service_name", svc.Name },
                    { "original_path", svc.PathName },
                    { "hijack_path", hijack },
                    { "start_name", svc.StartName },
                    { "hostname", graph.Hostname }
                });

                graph.AddEdge(currentUserId, nid, "PHCanHijackPath",
                    new Dictionary<string, object> { { "hijack_path", hijack }, { "mitre", "T1574.009" } });

                if (IsSystemAccount(svc.StartName))
                    graph.AddEdge(nid, systemNodeId, "PHRunsAs",
                        new Dictionary<string, object> { { "run_account", svc.StartName } });

                graph.AddFinding("Unquoted", "HIGH", $"Unquoted path '{svc.Name}': {svc.PathName}", $"Place {hijack}");
                count++;
            }

            Logger.Status($"Found {count} unquoted path(s)", count > 0 ? "finding" : "info");
        }

        // ── CHECK 3 ──────────────────────────────────────────────────
        private void CheckDLLHijacking(GraphBuilder graph)
        {
            Logger.Status("Checking writable PATH dirs for DLL hijacking...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemNodeId = graph.NewId("target", "SYSTEM");

            string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
            foreach (string dir in pathEnv.Split(';'))
            {
                if (string.IsNullOrWhiteSpace(dir)) continue;
                if (dir.StartsWith(@"C:\Windows", StringComparison.OrdinalIgnoreCase)) continue;
                if (!Directory.Exists(dir)) continue;

                if (AclHelpers.TestWritableAcl(dir))
                {
                    string nid = graph.NewId("pathdir", dir);
                    graph.AddNode(nid, new[] { "PHWritablePath" }, new Dictionary<string, object>
                    {
                        { "name", $"PATH:{dir}@{graph.Hostname}" },
                        { "directory", dir },
                        { "hostname", graph.Hostname }
                    });
                    graph.AddEdge(currentUserId, nid, "PHCanWriteTo",
                        new Dictionary<string, object> { { "mitre", "T1574.001" } });
                    graph.AddEdge(nid, systemNodeId, "PHDLLHijackTo");
                    graph.AddFinding("DLLHijack", "MEDIUM", $"Writable PATH dir: {dir}", "Plant DLL matching a name searched by a SYSTEM service");
                    count++;
                    Logger.Status($"Writable PATH dir: {dir}", "finding");
                }
            }

            Logger.Status($"Found {count} writable PATH dir(s)", count > 0 ? "finding" : "info");
        }

        // ── CHECK 29 ─────────────────────────────────────────────────
        private void CheckServiceRecoveryActions(GraphBuilder graph, List<ServiceInfo> services)
        {
            Logger.Status("Checking service failure recovery commands...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemNodeId = graph.NewId("target", "SYSTEM");

            foreach (var svc in services)
            {
                try
                {
                    // Use sc.exe qfailure to get recovery command
                    var proc = new System.Diagnostics.Process
                    {
                        StartInfo = new System.Diagnostics.ProcessStartInfo
                        {
                            FileName = "sc.exe",
                            Arguments = $"qfailure {svc.Name} 2",
                            RedirectStandardOutput = true,
                            UseShellExecute = false,
                            CreateNoWindow = true
                        }
                    };
                    proc.Start();
                    string output = proc.StandardOutput.ReadToEnd();
                    proc.WaitForExit();

                    var match = Regex.Match(output, @"COMMAND\s+LINE[^:]*:\s*(.+)", RegexOptions.IgnoreCase);
                    if (!match.Success) continue;

                    string cmdLine = match.Groups[1].Value.Trim();
                    if (string.IsNullOrEmpty(cmdLine)) continue;

                    string recoveryBin = ExtractBinaryFromPathName(cmdLine);
                    if (string.IsNullOrEmpty(recoveryBin) || !File.Exists(recoveryBin)) continue;

                    if (AclHelpers.TestWritableAcl(recoveryBin))
                    {
                        bool isSystem = IsSystemAccount(svc.StartName);
                        string nid = graph.NewId("service", svc.Name);
                        graph.AddNode(nid, new[] { "PHService" }, new Dictionary<string, object>
                        {
                            { "name", $"SVC:{svc.Name}@{graph.Hostname}" },
                            { "service_name", svc.Name },
                            { "start_name", svc.StartName },
                            { "binary_path", svc.PathName },
                            { "recovery_command", cmdLine },
                            { "recovery_binary", recoveryBin },
                            { "hostname", graph.Hostname }
                        });

                        if (isSystem)
                            graph.AddEdge(nid, systemNodeId, "PHRunsAs",
                                new Dictionary<string, object> { { "run_account", svc.StartName } });

                        graph.AddEdge(currentUserId, nid, "PHCanWriteRecoveryBin",
                            new Dictionary<string, object>
                            {
                                { "recovery_binary", recoveryBin },
                                { "recovery_command", cmdLine },
                                { "mitre", "T1574.010" }
                            });

                        graph.AddFinding("SvcRecovery", "HIGH",
                            $"Service '{svc.Name}' recovery binary writable: {recoveryBin}",
                            $"Replace {recoveryBin}, crash service with 'sc stop {svc.Name}'");
                        count++;
                        Logger.Status($"Writable recovery binary: {svc.Name} -> {recoveryBin}", "finding");
                    }
                }
                catch { }
            }

            Logger.Status($"Found {count} writable service recovery binary(ies)", count > 0 ? "finding" : "info");
        }

        // ── HELPERS ──────────────────────────────────────────────────

        private bool CanModifyServiceSddl(string serviceName)
        {
            try
            {
                string sddl = GetServiceSddl(serviceName);
                if (string.IsNullOrEmpty(sddl)) return false;

                string currentSid = WindowsIdentity.GetCurrent().User?.Value ?? "";
                // Look for WP/DC/WD/CC ACEs for broad groups or the current user SID
                bool match = Regex.IsMatch(sddl, @"\(A;;[A-Z]*(WP|DC|WD|CC)[A-Z]*;;(BU|AU|WD|IU)\)") ||
                             (!string.IsNullOrEmpty(currentSid) &&
                              Regex.IsMatch(sddl, $@"\(A;;[A-Z]*(WP|DC|WD|CC)[A-Z]*;;;{Regex.Escape(currentSid)}\)"));
                return match;
            }
            catch { return false; }
        }

        private bool IsSystemAccount(string account)
        {
            if (string.IsNullOrEmpty(account)) return false;
            foreach (string sa in _systemAccounts)
                if (account.Equals(sa, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        public static string ExtractBinaryFromPathName(string pathName)
        {
            if (string.IsNullOrEmpty(pathName)) return null;
            var m = Regex.Match(pathName, @"^""([^""]+)""");
            if (m.Success) return m.Groups[1].Value.Trim();
            m = Regex.Match(pathName, @"(\S+\.exe)", RegexOptions.IgnoreCase);
            if (m.Success) return m.Groups[1].Value.Trim();
            return pathName.Split(' ')[0].Trim();
        }

        private List<ServiceInfo> GetAllServices()
        {
            var result = new List<ServiceInfo>();
            try
            {
                using var servicesKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
                if (servicesKey == null) return result;

                foreach (string name in servicesKey.GetSubKeyNames())
                {
                    try
                    {
                        using var key = servicesKey.OpenSubKey(name);
                        if (key == null) continue;

                        // Type: 16=Win32OwnProcess, 32=Win32ShareProcess — skip kernel drivers
                        object typeVal = key.GetValue("Type");
                        if (typeVal is int t && t < 16) continue;

                        string imagePath = key.GetValue("ImagePath")?.ToString();
                        if (string.IsNullOrEmpty(imagePath)) continue;

                        string objectName = key.GetValue("ObjectName")?.ToString() ?? "LocalSystem";
                        object startVal = key.GetValue("Start");
                        int start = startVal is int s ? s : 99;

                        result.Add(new ServiceInfo
                        {
                            Name = name,
                            DisplayName = key.GetValue("DisplayName")?.ToString() ?? name,
                            StartName = objectName,
                            PathName = imagePath,
                            StartMode = start <= 1 ? "Boot" : start == 2 ? "Auto" : start == 3 ? "Demand" : "Disabled",
                            State = "Unknown"
                        });
                    }
                    catch { }
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Failed to enumerate services from registry: {ex.Message}", "warn");
            }
            return result;
        }

        private class ServiceInfo
        {
            public string Name { get; set; } = "";
            public string DisplayName { get; set; } = "";
            public string StartName { get; set; } = "";
            public string PathName { get; set; } = "";
            public string StartMode { get; set; } = "";
            public string State { get; set; } = "";
        }
    }
}
