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
                    graph.AddFinding("SvcPerms", "HIGH", $"Modifiable service '{svc.Name}' runs as {svc.StartName}", "sc config binpath= \"cmd.exe /c payload\"");
                    count++;
                }

                if (binWritable)
                {
                    graph.AddEdge(currentUserId, nid, "PHCanWriteBinary",
                        new Dictionary<string, object> { { "technique", "Replace binary" }, { "mitre", "T1574.010" } });
                    graph.AddFinding("SvcBin", "HIGH", $"Writable binary for '{svc.Name}': {bin}", "Replace binary with payload");
                    count++;
                }
            }

            Logger.Status($"Found {count} weak service(s)", count > 0 ? "finding" : "info");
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
