using System;
using System.Collections.Generic;
using System.Diagnostics;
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
    /// Covers checks 4, 8, 14 (UAC bypass), and related registry checks:
    ///   4. AlwaysInstallElevated
    ///   7. Autoruns (writable Run/RunOnce binaries)
    ///   8. Service registry key writability
    ///   UAC bypass detection
    ///   WSUS HTTP check (check 22)
    /// </summary>
    public class RegistryCollector : ICollector
    {
        public string Name => "Registry";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        public void Execute(GraphBuilder graph)
        {
            CheckAlwaysInstallElevated(graph);
            CheckAutoruns(graph);
            CheckServiceRegistryKeys(graph);
            CheckUACBypass(graph);
            CheckWSUSConfig(graph);
        }

        // ── CHECK 4: AlwaysInstallElevated ─────────────────────────
        private void CheckAlwaysInstallElevated(GraphBuilder graph)
        {
            Logger.Status("Checking AlwaysInstallElevated...", "info");
            try
            {
                int hklm = (int?)Registry.GetValue(
                    @"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Installer",
                    "AlwaysInstallElevated", 0) ?? 0;
                int hkcu = (int?)Registry.GetValue(
                    @"HKEY_CURRENT_USER\SOFTWARE\Policies\Microsoft\Windows\Installer",
                    "AlwaysInstallElevated", 0) ?? 0;

                if (hklm == 1 && hkcu == 1)
                {
                    string nid = graph.NewId("regkey", "AIE");
                    graph.AddNode(nid, new[] { "PHRegistryMisconfig" }, new Dictionary<string, object>
                    {
                        { "name", $"ALWAYSINSTALLELEVATED@{graph.Hostname}" },
                        { "hostname", graph.Hostname }
                    });
                    string currentUserId = graph.NewId("user", Environment.UserName);
                    string systemNodeId = graph.NewId("target", "SYSTEM");
                    graph.AddEdge(currentUserId, nid, "PHCanExploit",
                        new Dictionary<string, object> { { "mitre", "T1548.002" } });
                    graph.AddEdge(nid, systemNodeId, "PHEscalatesTo");
                    graph.AddFinding("AIE", "CRITICAL", "AlwaysInstallElevated is enabled!", "msiexec /quiet /qn /i evil.msi");
                    Logger.Status("AlwaysInstallElevated ENABLED!", "finding");
                }
                else
                {
                    Logger.Status("AlwaysInstallElevated not set", "info");
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Error in AlwaysInstallElevated: {ex.Message}", "warn");
            }
        }

        // ── CHECK 7: Autoruns ──────────────────────────────────────
        private void CheckAutoruns(GraphBuilder graph)
        {
            Logger.Status("Checking autorun executables...", "info");
            int count = 0;

            string currentUserId = graph.NewId("user", Environment.UserName);
            string adminNodeId = graph.NewId("target", "LocalAdmin");

            string[] runKeys = new[]
            {
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
            };

            // HKLM
            foreach (string keyPath in runKeys)
            {
                CheckAutorunKey(graph, Registry.LocalMachine, keyPath, "HKLM", currentUserId, adminNodeId, ref count);
            }
            // HKCU
            CheckAutorunKey(graph, Registry.CurrentUser,
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU", currentUserId, adminNodeId, ref count);

            Logger.Status($"Found {count} writable autorun binary(ies)", count > 0 ? "finding" : "info");
        }

        private void CheckAutorunKey(GraphBuilder graph, RegistryKey hive, string subKeyPath, string hiveLabel,
            string currentUserId, string adminNodeId, ref int count)
        {
            try
            {
                using var key = hive.OpenSubKey(subKeyPath);
                if (key == null) return;

                foreach (string valName in key.GetValueNames())
                {
                    object val = key.GetValue(valName);
                    if (val == null) continue;

                    var m = Regex.Match(val.ToString(), @"([A-Za-z]:\\[^\s""]+\.exe)", RegexOptions.IgnoreCase);
                    if (!m.Success) continue;

                    string exe = m.Groups[1].Value;
                    if (!File.Exists(exe)) continue;
                    if (!AclHelpers.TestWritableAcl(exe)) continue;

                    string fullKeyPath = $"{hiveLabel}:\\{subKeyPath}";
                    string nid = graph.NewId("autorun", $"{valName}_{fullKeyPath}");
                    graph.AddNode(nid, new[] { "PHAutoRun" }, new Dictionary<string, object>
                    {
                        { "name", $"AUTORUN:{valName}@{graph.Hostname}" },
                        { "reg_key", fullKeyPath },
                        { "executable", exe },
                        { "hostname", graph.Hostname }
                    });

                    graph.AddEdge(currentUserId, nid, "PHCanWriteAutorun",
                        new Dictionary<string, object> { { "mitre", "T1547.001" } });

                    if (hiveLabel == "HKLM")
                        graph.AddEdge(nid, adminNodeId, "PHExecutesAs");

                    graph.AddFinding("Autorun", "MEDIUM", $"Writable autorun '{valName}': {exe}", "Replace binary");
                    Logger.Status($"Writable autorun: {valName} -> {exe}", "finding");
                    count++;
                }
            }
            catch { }
        }

        // ── CHECK 8: Service Registry Keys ─────────────────────────
        private void CheckServiceRegistryKeys(GraphBuilder graph)
        {
            Logger.Status("Checking service registry keys...", "info");
            int count = 0;

            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemNodeId = graph.NewId("target", "SYSTEM");

            try
            {
                using var servicesKey = Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Services");
                if (servicesKey == null) return;

                foreach (string subName in servicesKey.GetSubKeyNames())
                {
                    try
                    {
                        string subKeyPath = $@"SYSTEM\CurrentControlSet\Services\{subName}";
                        bool isWritable = IsRegistryKeyWritable(Registry.LocalMachine, subKeyPath);
                        if (!isWritable) continue;

                        using var subKey = Registry.LocalMachine.OpenSubKey(subKeyPath);
                        if (subKey == null) continue;

                        object startVal = subKey.GetValue("Start");
                        object imagePathVal = subKey.GetValue("ImagePath");
                        if (startVal == null || imagePathVal == null) continue;

                        int start = (int)startVal;
                        if (start > 3) continue; // Only auto/demand start

                        string nid = graph.NewId("regservice", subName);
                        graph.AddNode(nid, new[] { "PHWritableRegKey" }, new Dictionary<string, object>
                        {
                            { "name", $"REGKEY:{subName}@{graph.Hostname}" },
                            { "service", subName },
                            { "image_path", imagePathVal.ToString() },
                            { "hostname", graph.Hostname }
                        });

                        graph.AddEdge(currentUserId, nid, "PHCanModifyRegKey",
                            new Dictionary<string, object> { { "mitre", "T1574.011" } });

                        string objectName = subKey.GetValue("ObjectName")?.ToString() ?? "";
                        if (string.IsNullOrEmpty(objectName) ||
                            Regex.IsMatch(objectName, "SYSTEM|LocalSystem", RegexOptions.IgnoreCase))
                        {
                            graph.AddEdge(nid, systemNodeId, "PHRunsAs");
                        }

                        graph.AddFinding("RegKey", "HIGH", $"Writable registry key for '{subName}'", $"Set ImagePath to payload, restart service");
                        Logger.Status($"Writable service registry key: {subName}", "finding");
                        count++;
                    }
                    catch { }
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Error in RegistryKeys: {ex.Message}", "warn");
            }

            Logger.Status($"Found {count} writable registry service key(s)", count > 0 ? "finding" : "info");
        }

        // ── UAC Bypass ─────────────────────────────────────────────
        private void CheckUACBypass(GraphBuilder graph)
        {
            Logger.Status("Checking UAC bypass opportunities...", "info");
            try
            {
                bool isAdmin = new WindowsPrincipal(WindowsIdentity.GetCurrent())
                    .IsInRole(WindowsBuiltInRole.Administrator);
                if (!isAdmin) return;

                // Check if running non-elevated (filtered token)
                IntPtr token = WindowsIdentity.GetCurrent().Token;
                // Simplified check: if user is admin but process is not elevated
                // In practice, this is a best-effort check
                int consentBehavior = (int?)Registry.GetValue(
                    @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                    "ConsentPromptBehaviorAdmin", 5) ?? 5;

                bool uacEnabled = ((int?)Registry.GetValue(
                    @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                    "EnableLUA", 1) ?? 1) == 1;

                if (uacEnabled && (consentBehavior == 0))
                {
                    string nid = graph.NewId("uac", "UACBypass");
                    graph.AddNode(nid, new[] { "PHUACBypass" }, new Dictionary<string, object>
                    {
                        { "name", $"UACBYPASS@{graph.Hostname}" },
                        { "uac_enabled", uacEnabled },
                        { "consent_behavior", consentBehavior },
                        { "hostname", graph.Hostname }
                    });

                    string currentUserId = graph.NewId("user", Environment.UserName);
                    string adminNodeId = graph.NewId("target", "LocalAdmin");
                    graph.AddEdge(currentUserId, nid, "PHCanBypassUAC",
                        new Dictionary<string, object> { { "mitre", "T1548.002" } });
                    graph.AddEdge(nid, adminNodeId, "PHEscalatesTo");
                    graph.AddFinding("UACBypass", "HIGH",
                        "UAC consent behavior = 0 (auto-elevate). No prompt for admin processes.",
                        "Use any auto-elevation technique (fodhelper, eventvwr, etc.)");
                    Logger.Status("UAC bypass opportunity: ConsentPromptBehaviorAdmin=0", "finding");
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Error in UACBypass: {ex.Message}", "warn");
            }
        }

        // ── CHECK 22: WSUS Config ──────────────────────────────────
        private void CheckWSUSConfig(GraphBuilder graph)
        {
            Logger.Status("Checking WSUS configuration...", "info");
            try
            {
                string wsusServer = Registry.GetValue(
                    @"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
                    "WUServer", null)?.ToString();

                if (string.IsNullOrEmpty(wsusServer)) return;
                if (!wsusServer.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) return;

                string nid = graph.NewId("wsus", wsusServer);
                graph.AddNode(nid, new[] { "PHWSUSConfig" }, new Dictionary<string, object>
                {
                    { "name", $"WSUS:{wsusServer}@{graph.Hostname}" },
                    { "wsus_server", wsusServer },
                    { "hostname", graph.Hostname }
                });

                string currentUserId = graph.NewId("user", Environment.UserName);
                string systemNodeId = graph.NewId("target", "SYSTEM");
                graph.AddEdge(currentUserId, nid, "PHCanExploitWSUS",
                    new Dictionary<string, object> { { "mitre", "T1557" } });
                graph.AddEdge(nid, systemNodeId, "PHEscalatesTo");
                graph.AddFinding("WSUS", "HIGH", $"WSUS configured over HTTP: {wsusServer}",
                    "MITM WSUS traffic and inject malicious update package (SharpWSUS, WSUSpendu)");
                Logger.Status($"WSUS over HTTP: {wsusServer}", "finding");
            }
            catch (Exception ex)
            {
                Logger.Status($"Error checking WSUS: {ex.Message}", "warn");
            }
        }

        // ── Registry ACL helper ────────────────────────────────────
        private bool IsRegistryKeyWritable(RegistryKey hive, string subKeyPath)
        {
            try
            {
                var identity = WindowsIdentity.GetCurrent();
                var groups = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                    { "Everyone", @"BUILTIN\Users", "Authenticated Users", Environment.UserName };

                if (identity.Groups != null)
                {
                    foreach (var g in identity.Groups)
                    {
                        try { groups.Add(g.Translate(typeof(NTAccount)).Value); } catch { }
                    }
                }

                using var key = hive.OpenSubKey(subKeyPath);
                if (key == null) return false;

                var security = key.GetAccessControl();
                var rules = security.GetAccessRules(true, true, typeof(NTAccount));
                foreach (RegistryAccessRule rule in rules)
                {
                    if (rule.AccessControlType == AccessControlType.Allow)
                    {
                        bool writeable = (rule.RegistryRights & RegistryRights.WriteKey) == RegistryRights.WriteKey ||
                                         (rule.RegistryRights & RegistryRights.FullControl) == RegistryRights.FullControl ||
                                         (rule.RegistryRights & RegistryRights.SetValue) == RegistryRights.SetValue;
                        if (!writeable) continue;

                        string id = rule.IdentityReference.Value;
                        foreach (string g in groups)
                        {
                            if (id.IndexOf(g, StringComparison.OrdinalIgnoreCase) >= 0) return true;
                        }
                    }
                }
            }
            catch { }
            return false;
        }
    }
}
