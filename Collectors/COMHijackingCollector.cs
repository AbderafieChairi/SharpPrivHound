using System;
using System.Collections.Generic;
using System.IO;
using Microsoft.Win32;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    /// <summary>
    /// Check 23: COM Object Hijacking (MITRE T1546.015).
    ///
    /// Two complementary primitives are audited:
    ///   A. Per-user shadow (HKCU override): for a curated set of CLSIDs that are
    ///      loaded by privileged processes (Task Scheduler, Event Viewer, Explorer,
    ///      ...), a low-priv user can create an HKCU\Software\Classes\CLSID entry
    ///      that shadows the HKLM/HKCR registration — no ACL weakness required.
    ///   B. Server-module weakness (bounded HKLM CLSID enumeration): any CLSID
    ///      whose InprocServer32/LocalServer32 resolves to a module that is either
    ///      MISSING and plantable (orphaned/phantom COM — e.g. left behind after an
    ///      uninstall) or RESIDENT-but-unprivileged-writable (overwrite). This is
    ///      the case the previous hardcoded-only implementation could not see.
    ///
    /// Vector B uses the SID-based AclHelpers (GetWritableTargetReason /
    /// BuildUnprivilegedSids), not the token-based TestWritableAcl, so it does not
    /// false-positive on non-writable System32 servers under a filtered-admin token.
    /// </summary>
    public class COMHijackingCollector : ICollector
    {
        public string Name => "COMHijacking";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        private const int MaxClsidsScanned = 12000;
        private const int MaxEnumeratedFindings = 60;

        private struct COMEntry
        {
            public string CLSID;
            public string Description;
        }

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Checking COM object hijacking opportunities...", "info");
            int count = 0;

            string currentUserId = graph.NewId("user", Environment.UserName);
            string adminNodeId = graph.NewId("target", "LocalAdmin");
            var unprivSids = AclHelpers.BuildUnprivilegedSids();
            var emitted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            // Materialize the privileged-context target node so PHExecutesAs edges
            // have a real endpoint even on a COMHijacking-only run.
            graph.AddNode(adminNodeId, new[] { "PHPrivTarget" }, new Dictionary<string, object>
            {
                { "name", $"ADMIN:BUILTIN\\Administrators@{graph.Hostname}" },
                { "account", "BUILTIN\\Administrators" },
                { "hostname", graph.Hostname }
            });

            count += CheckKnownHkcuShadow(graph, currentUserId, adminNodeId, emitted);
            count += EnumerateHklmClsidServers(graph, currentUserId, adminNodeId, unprivSids, emitted);

            Logger.Status($"Found {count} hijackable COM object(s)", count > 0 ? "finding" : "info");
        }

        // ── Vector A: curated per-user shadow (HKCU override absent) ──────────
        private int CheckKnownHkcuShadow(GraphBuilder graph, string currentUserId,
            string adminNodeId, HashSet<string> emitted)
        {
            int count = 0;
            var hijackableCLSIDs = new[]
            {
                new COMEntry { CLSID = "{0f87369f-a4e5-4cfc-bd3e-73e6154572dd}", Description = "Scheduled Task Handler" },
                new COMEntry { CLSID = "{4590F811-1D3A-11D0-891F-00AA004B2E24}", Description = "WBEM Locator" },
                new COMEntry { CLSID = "{F56F6FDD-AA9D-4618-A949-C1B91AF43B1A}", Description = "TaskBand Shell" },
                new COMEntry { CLSID = "{C08AFD90-F2A1-11D1-8455-00A0C91F3880}", Description = "SysTray" },
                new COMEntry { CLSID = "{E6015C5B-B743-4A65-A1CF-4F26D877354A}", Description = "DeviceAssociation" },
                new COMEntry { CLSID = "{97D17A04-4438-4C29-A86A-4D2C2BC8B952}", Description = "EventViewer COM" }
            };

            foreach (var entry in hijackableCLSIDs)
            {
                try
                {
                    string dllPath = null;
                    foreach (string server in new[] { "InprocServer32", "LocalServer32" })
                    {
                        using (var hkcrKey = Registry.ClassesRoot.OpenSubKey($@"CLSID\{entry.CLSID}\{server}"))
                        {
                            if (hkcrKey == null) continue;
                            dllPath = hkcrKey.GetValue("")?.ToString();
                            if (!string.IsNullOrEmpty(dllPath)) break;
                        }
                    }
                    if (dllPath == null) continue; // not registered on this OS

                    // Already has a per-user shadow? then not hijackable this way.
                    using (var hkcuKey = Registry.CurrentUser.OpenSubKey($@"Software\Classes\CLSID\{entry.CLSID}"))
                    {
                        if (hkcuKey != null) continue;
                    }

                    if (!emitted.Add(entry.CLSID)) continue;

                    string nid = graph.NewId("comhijack", entry.CLSID);
                    graph.AddNode(nid, new[] { "PHCOMHijack" }, new Dictionary<string, object>
                    {
                        { "name", $"COM:{entry.Description}@{graph.Hostname}" },
                        { "clsid", entry.CLSID },
                        { "description", entry.Description },
                        { "original_dll", dllPath },
                        { "method", "hkcu_shadow" },
                        { "hostname", graph.Hostname }
                    });
                    graph.AddEdge(currentUserId, nid, "PHCanHijackCOM", new Dictionary<string, object>
                    {
                        { "mitre", "T1546.015" }, { "clsid", entry.CLSID }, { "method", "hkcu_shadow" }
                    });
                    graph.AddEdge(nid, adminNodeId, "PHExecutesAs", new Dictionary<string, object>
                    {
                        { "technique", "COM hijack to privileged context" }
                    });
                    graph.AddFinding("COMHijack", "MEDIUM",
                        $"Hijackable COM object: {entry.Description} ({entry.CLSID})",
                        $"Create HKCU\\Software\\Classes\\CLSID\\{entry.CLSID}\\InprocServer32 with a malicious DLL");
                    Logger.Status($"Found hijackable COM object (HKCU shadow): {entry.Description}", "finding");
                    count++;
                }
                catch (Exception ex)
                {
                    Logger.Status($"Error checking CLSID {entry.CLSID}: {ex.Message}", "warn");
                }
            }
            return count;
        }

        // ── Vector B: HKLM CLSID enumeration for phantom/writable servers ─────
        private int EnumerateHklmClsidServers(GraphBuilder graph, string currentUserId,
            string adminNodeId, ISet<string> unprivSids, HashSet<string> emitted)
        {
            int count = 0;
            int scanned = 0;

            foreach (RegistryView view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
            {
                if (count >= MaxEnumeratedFindings || scanned >= MaxClsidsScanned) break;
                try
                {
                    using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                    using (var clsidRoot = baseKey.OpenSubKey(@"SOFTWARE\Classes\CLSID"))
                    {
                        if (clsidRoot == null) continue;
                        foreach (string clsid in clsidRoot.GetSubKeyNames())
                        {
                            if (count >= MaxEnumeratedFindings || scanned >= MaxClsidsScanned) break;
                            scanned++;
                            try
                            {
                                foreach (string server in new[] { "InprocServer32", "LocalServer32" })
                                {
                                    using (var sk = clsidRoot.OpenSubKey($@"{clsid}\{server}"))
                                    {
                                        if (sk == null) continue;
                                        string raw = sk.GetValue(null) as string;
                                        string path = ExtractComServerPath(raw);
                                        if (string.IsNullOrEmpty(path)) continue;

                                        string method, severity, findingType, how;
                                        if (File.Exists(path))
                                        {
                                            string reason = AclHelpers.GetWritableTargetReason(path, unprivSids);
                                            if (string.IsNullOrEmpty(reason) ||
                                                !reason.StartsWith("file is writable", StringComparison.OrdinalIgnoreCase))
                                                continue;
                                            method = "writable_server"; severity = "HIGH";
                                            findingType = "COMHijackWritable";
                                            how = $"Overwrite the COM server module {path} ({reason})";
                                        }
                                        else
                                        {
                                            string reason = AclHelpers.GetWritableTargetReason(path, unprivSids);
                                            if (string.IsNullOrEmpty(reason)) continue;
                                            method = "phantom_server"; severity = "HIGH";
                                            findingType = "COMHijackPhantom";
                                            how = $"Plant a payload at the missing COM server {path} ({reason})";
                                        }

                                        if (!emitted.Add(clsid)) continue;

                                        string nid = graph.NewId("comhijack", clsid);
                                        graph.AddNode(nid, new[] { "PHCOMHijack" }, new Dictionary<string, object>
                                        {
                                            { "name", $"COM:{clsid}@{graph.Hostname}" },
                                            { "clsid", clsid },
                                            { "description", server },
                                            { "original_dll", path },
                                            { "method", method },
                                            { "server_type", server },
                                            { "hostname", graph.Hostname }
                                        });
                                        graph.AddEdge(currentUserId, nid, "PHCanHijackCOM", new Dictionary<string, object>
                                        {
                                            { "mitre", "T1546.015" }, { "clsid", clsid },
                                            { "method", method }, { "server_module", path }, { "severity", severity }
                                        });
                                        graph.AddEdge(nid, adminNodeId, "PHExecutesAs", new Dictionary<string, object>
                                        {
                                            { "technique", "COM hijack to privileged context" }
                                        });
                                        graph.AddFinding(findingType, severity,
                                            $"Hijackable COM server ({method}) for CLSID {clsid}: {path}", how);
                                        Logger.Status($"Found hijackable COM server ({method}): {clsid} -> {path}", "finding");
                                        count++;
                                        break; // one server per CLSID is enough
                                    }
                                }
                            }
                            catch { /* skip unreadable CLSID key */ }
                        }
                    }
                }
                catch (Exception ex)
                {
                    Logger.Status($"COM CLSID enumeration ({view}) failed: {ex.Message}", "warn");
                }
            }
            return count;
        }

        /// <summary>Normalizes a COM server value to an absolute module path.</summary>
        private static string ExtractComServerPath(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return null;
            string v = Environment.ExpandEnvironmentVariables(raw.Trim());
            if (v.StartsWith("\"", StringComparison.Ordinal))
            {
                int end = v.IndexOf('"', 1);
                if (end > 1) v = v.Substring(1, end - 1);
            }
            else
            {
                // LocalServer32 may carry arguments after the exe path.
                int exeIdx = v.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
                if (exeIdx > 0) v = v.Substring(0, exeIdx + 4);
            }
            v = v.Trim();
            if (string.IsNullOrEmpty(v)) return null;

            // Bare module name -> resolve against System32 (its default search home).
            if (v.IndexOf('\\') < 0 && v.IndexOf('/') < 0 &&
                !(v.Length >= 2 && v[1] == ':'))
            {
                v = Path.Combine(
                    Environment.GetEnvironmentVariable("WINDIR") ?? @"C:\Windows",
                    "System32", v);
            }
            // Only reason about local absolute paths.
            if (v.Length < 2 || v[1] != ':') return null;
            return v;
        }
    }
}

// Orphaned/phantom COM objects (e.g. left after an uninstall) are now covered by
// Vector B (EnumerateHklmClsidServers), which flags any CLSID whose server module
// is missing-and-plantable or resident-and-writable. Ref:
// https://github.com/nccgroup/acCOMplice/blob/master/COMHijackToolkit/COMHijackToolkit.ps1
