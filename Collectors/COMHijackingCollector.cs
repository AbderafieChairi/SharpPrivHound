using System;
using System.Collections.Generic;
using Microsoft.Win32;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    /// <summary>
    /// Check 23: COM Object Hijacking
    /// Finds CLSIDs registered in HKLM/HKCR that do not have an override in HKCU.
    /// A low-privileged user can create the HKCU entry to hijack the COM object
    /// when it is instantiated by a privileged process (e.g. Task Scheduler, Event Viewer).
    /// </summary>
    public class COMHijackingCollector : ICollector
    {
        public string Name => "COMHijacking";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        private struct COMEntry
        {
            public string CLSID;
            public string Description;
        }

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Checking COM object hijacking opportunities...", "info");
            int count = 0;

            // Known hijackable CLSIDs that often run in SYSTEM or high-privilege contexts
            var hijackableCLSIDs = new[]
            {
                new COMEntry { CLSID = "{0f87369f-a4e5-4cfc-bd3e-73e6154572dd}", Description = "Scheduled Task Handler" },
                new COMEntry { CLSID = "{4590F811-1D3A-11D0-891F-00AA004B2E24}", Description = "WBEM Locator" },
                new COMEntry { CLSID = "{F56F6FDD-AA9D-4618-A949-C1B91AF43B1A}", Description = "TaskBand Shell" },
                new COMEntry { CLSID = "{C08AFD90-F2A1-11D1-8455-00A0C91F3880}", Description = "SysTray" },
                new COMEntry { CLSID = "{E6015C5B-B743-4A65-A1CF-4F26D877354A}", Description = "DeviceAssociation" },
                new COMEntry { CLSID = "{97D17A04-4438-4C29-A86A-4D2C2BC8B952}", Description = "EventViewer COM" }
            };

            string currentUserId = graph.NewId("user", Environment.UserName);
            string adminNodeId = graph.NewId("target", "LocalAdmin");

            foreach (var entry in hijackableCLSIDs)
            {
                try
                {
                    // Check if HKCR has the CLSID
                    string hkcrPath = $@"CLSID\{entry.CLSID}\InprocServer32";
                    using (var hkcrKey = Registry.ClassesRoot.OpenSubKey(hkcrPath))
                    {
                        if (hkcrKey != null)
                        {
                            // Check if HKCU override already exists
                            string hkcuPath = $@"Software\Classes\CLSID\{entry.CLSID}";
                            using (var hkcuKey = Registry.CurrentUser.OpenSubKey(hkcuPath))
                            {
                                if (hkcuKey == null)
                                {
                                    // Opportunity found: HKCR exists but HKCU doesn't
                                    string dllPath = hkcrKey.GetValue("")?.ToString() ?? "Unknown";
                                    string nid = graph.NewId("comhijack", entry.CLSID);

                                    graph.AddNode(nid, new[] { "PHCOMHijack" }, new Dictionary<string, object>
                                    {
                                        { "name", $"COM:{entry.Description}@{graph.Hostname}" },
                                        { "clsid", entry.CLSID },
                                        { "description", entry.Description },
                                        { "original_dll", dllPath },
                                        { "hostname", graph.Hostname }
                                    });

                                    graph.AddEdge(currentUserId, nid, "PHCanHijackCOM", new Dictionary<string, object>
                                    {
                                        { "mitre", "T1546.015" },
                                        { "clsid", entry.CLSID }
                                    });

                                    graph.AddEdge(nid, adminNodeId, "PHExecutesAs", new Dictionary<string, object>
                                    {
                                        { "technique", "COM hijack to privileged context" }
                                    });

                                    graph.AddFinding("COMHijack", "MEDIUM", 
                                        $"Hijackable COM object: {entry.Description} ({entry.CLSID})",
                                        $"Create HKCU\\Software\\Classes\\CLSID\\{entry.CLSID}\\InprocServer32 with malicious DLL");

                                    Logger.Status($"Found hijackable COM object: {entry.Description}", "finding");
                                    count++;
                                }
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    Logger.Status($"Error checking CLSID {entry.CLSID}: {ex.Message}", "warn");
                }
            }

            Logger.Status($"Found {count} hijackable COM object(s)", count > 0 ? "finding" : "info");
        }
    }
}


// #TO-DO: add collecting orphans COM Objects after uninstalling an application : https://github.com/nccgroup/acCOMplice/blob/master/COMHijackToolkit/COMHijackToolkit.ps1