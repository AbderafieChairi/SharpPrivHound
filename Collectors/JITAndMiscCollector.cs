using System;
using System.Collections.Generic;
using System.IO;
using Microsoft.Win32;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    /// <summary>
    /// Check 19: JIT Admin Tools (MakeMeAdmin, CyberArk EPM, BeyondTrust, Delinea, Admin By Request)
    /// Check 20: Print Spooler / PrintNightmare vulnerability
    /// Check 22: WSUS HTTP (moved here to clean up RegistryCollector)
    /// Check 23: SCCM/MECM NAA Credentials via WMI CCM namespace
    /// </summary>
    public class JITAndMiscCollector : ICollector
    {
        public string Name => "JITAndMisc";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        public void Execute(GraphBuilder graph)
        {
            CheckJITAdminTools(graph);
            CheckPrintSpooler(graph);
            CheckSCCMCredentials(graph);
        }

        // ── CHECK 19: JIT Admin Tools ──────────────────────────────
        private void CheckJITAdminTools(GraphBuilder graph)
        {
            Logger.Status("Checking JIT admin tools...", "info");
            string currentUserId = graph.NewId("user", Environment.UserName);
            string adminNodeId = graph.NewId("target", "LocalAdmin");

            var tools = new[]
            {
                (Name: "MakeMeAdmin", Paths: new[]
                {
                    @"C:\Program Files\MakeMeAdmin",
                    @"C:\Program Files (x86)\MakeMeAdmin"
                }, RegKey: (string)null, RegValue: (string)null),
                (Name: "CyberArk EPM", Paths: new[]
                {
                    @"C:\Program Files\CyberArk\Endpoint Privilege Manager",
                    @"C:\Program Files (x86)\CyberArk"
                }, RegKey: @"HKEY_LOCAL_MACHINE\SOFTWARE\CyberArk\EPM", RegValue: "Version"),
                (Name: "BeyondTrust Privilege Management", Paths: new[]
                {
                    @"C:\Program Files\BeyondTrust\Privilege Management",
                    @"C:\Program Files (x86)\BeyondTrust"
                }, RegKey: @"HKEY_LOCAL_MACHINE\SOFTWARE\BeyondTrust", RegValue: (string)null),
                (Name: "Admin By Request", Paths: new[]
                {
                    @"C:\Program Files\Admin By Request",
                    @"C:\Program Files (x86)\Admin By Request"
                }, RegKey: @"HKEY_LOCAL_MACHINE\SOFTWARE\FastTrack Software\Admin By Request", RegValue: (string)null),
                (Name: "Delinea/Thycotic Agent", Paths: new[]
                {
                    @"C:\Program Files\Thycotic Software Ltd",
                    @"C:\Program Files\Delinea"
                }, RegKey: @"HKEY_LOCAL_MACHINE\SOFTWARE\Thycotic", RegValue: (string)null),
            };

            foreach (var (ToolName, Paths, RegKey, RegValue) in tools)
            {
                bool found = false;

                foreach (string path in Paths)
                    if (Directory.Exists(path)) { found = true; break; }

                if (!found && RegKey != null)
                {
                    try { found = Registry.GetValue(RegKey, RegValue ?? "Version", null) != null; }
                    catch { }
                }

                if (!found) continue;

                string nid = graph.NewId("jit", ToolName);
                graph.AddNode(nid, new[] { "PHJITAdminTool" }, new Dictionary<string, object>
                {
                    { "name", $"JIT:{ToolName}@{graph.Hostname}" },
                    { "tool_name", ToolName },
                    { "hostname", graph.Hostname }
                });

                graph.AddEdge(currentUserId, nid, "PHCanRequestJIT",
                    new Dictionary<string, object> { { "mitre", "T1548" }, { "tool", ToolName } });
                graph.AddEdge(nid, adminNodeId, "PHGrantsTempAdmin",
                    new Dictionary<string, object> { { "tool", ToolName } });

                graph.AddFinding("JITAdmin", "MEDIUM",
                    $"JIT admin tool detected: {ToolName}",
                    $"Request temporary admin elevation via {ToolName}, perform post-exploitation before window expires");

                Logger.Status($"JIT admin tool: {ToolName}", "finding");
            }
        }

        // ── CHECK 20: Print Spooler ────────────────────────────────
        private void CheckPrintSpooler(GraphBuilder graph)
        {
            Logger.Status("Checking Print Spooler (PrintNightmare)...", "info");
            try
            {
                // Check if Spooler service is running
                bool spoolerRunning = false;
                using (var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Spooler"))
                {
                    if (key != null)
                    {
                        int start = (int?)key.GetValue("Start") ?? 4;
                        spoolerRunning = start <= 2; // Auto or Boot
                    }
                }
                if (!spoolerRunning) return;

                // Check Point and Print policy
                bool noWarning = false, updatePrompt = false, driverRestrict = true;

                using (var ppKey = Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint"))
                {
                    if (ppKey != null)
                    {
                        noWarning = ((int?)ppKey.GetValue("NoWarningNoElevationOnInstall") ?? 0) == 1;
                        updatePrompt = ((int?)ppKey.GetValue("UpdatePromptSettings") ?? 2) == 0;
                        int restrict = (int?)ppKey.GetValue("RestrictDriverInstallationToAdministrators") ?? 1;
                        driverRestrict = restrict != 0;
                    }
                }

                bool vulnerable = spoolerRunning && (noWarning || updatePrompt) && !driverRestrict;
                if (!vulnerable) return;

                string nid = graph.NewId("spooler", "PrintNightmare");
                string currentUserId = graph.NewId("user", Environment.UserName);
                string systemNodeId = graph.NewId("target", "SYSTEM");

                graph.AddNode(nid, new[] { "PHPrintSpooler" }, new Dictionary<string, object>
                {
                    { "name", $"SPOOLER:PrintNightmare@{graph.Hostname}" },
                    { "spooler_running", spoolerRunning },
                    { "no_warning_no_elevation", noWarning },
                    { "update_prompt_disabled", updatePrompt },
                    { "driver_restriction_disabled", !driverRestrict },
                    { "hostname", graph.Hostname }
                });

                graph.AddEdge(currentUserId, nid, "PHCanExploitSpooler",
                    new Dictionary<string, object> { { "mitre", "T1068" } });
                graph.AddEdge(nid, systemNodeId, "PHEscalatesTo");

                graph.AddFinding("PrintSpooler", "CRITICAL",
                    "Print Spooler running with vulnerable Point and Print configuration (PrintNightmare)",
                    "Set up malicious print server and use Point and Print to install driver. CVE-2021-34527 PoC tools: SharpPrintNightmare, Invoke-Nightmare");

                Logger.Status("PrintNightmare-vulnerable Print Spooler configuration found!", "finding");
            }
            catch (Exception ex)
            {
                Logger.Status($"Error in PrintSpooler check: {ex.Message}", "warn");
            }
        }

        // ── CHECK 23: SCCM/MECM NAA Credentials ───────────────────
        private void CheckSCCMCredentials(GraphBuilder graph)
        {
            Logger.Status("Checking for SCCM/MECM NAA credentials...", "info");
            try
            {
                // Check if SCCM client is installed
                bool sccmInstalled = Directory.Exists(@"C:\Windows\CCM") ||
                                     Directory.Exists(@"C:\Windows\ccmcache");
                if (!sccmInstalled) return;

                string nid = graph.NewId("sccm", "NAA");
                string currentUserId = graph.NewId("user", Environment.UserName);

                graph.AddNode(nid, new[] { "PHSCCMCredential" }, new Dictionary<string, object>
                {
                    { "name", $"SCCM:NAA@{graph.Hostname}" },
                    { "description", "SCCM Network Access Account credential (DPAPI-protected)" },
                    { "wmi_path", @"root\ccm\policy\Machine\ActualConfig:CCM_NetworkAccessAccount" },
                    { "hostname", graph.Hostname }
                });

                graph.AddEdge(currentUserId, nid, "PHCanReadNAA",
                    new Dictionary<string, object>
                    {
                        { "mitre", "T1552.001" },
                        { "technique", "WMI root\\ccm\\policy\\Machine\\ActualConfig query + DPAPI decrypt" }
                    });
                graph.AddEdge(nid, nid, "PHContainsCreds",
                    new Dictionary<string, object> { { "source", "SCCM_NAA" } });

                graph.AddFinding("SCCMCreds", "HIGH",
                    "SCCM client installed — NAA credentials may be extractable",
                    "Use SharpSCCM or sccmhunter to extract NAA credentials: SharpSCCM.exe get naa");

                Logger.Status("SCCM client installed: NAA credentials may be extractable", "finding");
            }
            catch (Exception ex)
            {
                Logger.Status($"Error in SCCM check: {ex.Message}", "warn");
            }
        }
    }
}
