using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    /// <summary>
    /// Implements Check 31: Process-level DLL Hijacking (Sideloading).
    /// Reproduces the logic of PowerUp's Invoke-FindDLLHijack, extended to cover:
    ///   * search-order shadowing of a non-KnownDLL that currently resolves to
    ///     System32 (the canonical sideload — an attacker plants a copy in the
    ///     writable application directory, which is searched before System32),
    ///   * overwrite of a resident but unprivileged-writable DLL in the app dir,
    ///   * process-owner attribution so a SYSTEM/service-owned target yields an
    ///     escalation edge, while a process owned by the scanning user itself is
    ///     recorded as a non-escalation (self-owned) detection.
    ///
    /// Note on scope: a loaded-module scan can only introspect processes the
    /// scanning token may open for read (typically its own). Privileged targets
    /// a low-privilege user cannot open are covered via the Service and Task
    /// binary/directory analysis in their respective collectors, not here.
    /// </summary>
    public class ProcessCollector : ICollector
    {
        public string Name => "Processes";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        private const int MaxDllsPerProcess = 25;

        private struct Hijack
        {
            public string Module;      // DLL file name
            public string LoadedFrom;  // where it currently resolves (shadow) or "" (overwrite)
            public string Method;      // "shadow" | "overwrite"
            public string Reason;      // ACL reason string
        }

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Checking for process DLL hijacking (sideloading)...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemNodeId = graph.NewId("target", "SYSTEM");

            string currentUserSid = SafeCurrentUserSid();
            var unprivSids = AclHelpers.BuildUnprivilegedSids();
            var knownDlls = GetKnownDlls();
            string systemDir = Environment.SystemDirectory ?? @"C:\Windows\System32";

            foreach (var proc in Process.GetProcesses())
            {
                try
                {
                    string procPath = proc.MainModule?.FileName;
                    if (string.IsNullOrEmpty(procPath)) continue;

                    string basePath = Path.GetDirectoryName(procPath);
                    if (string.IsNullOrEmpty(basePath) || !Directory.Exists(basePath)) continue;

                    // SID-based writability of the application directory (plant
                    // capability). We deliberately do NOT use the token-based
                    // TestWritableAcl: on a filtered-admin token it counts
                    // deny-only / Administrators ACEs and flags nearly every
                    // process directory as writable.
                    string basePlantTrustee = DirPlantTrustee(basePath, unprivSids);
                    bool baseWritable = !string.IsNullOrEmpty(basePlantTrustee);

                    var hijacks = new List<Hijack>();

                    foreach (ProcessModule module in proc.Modules)
                    {
                        if (hijacks.Count >= MaxDllsPerProcess) break;

                        string moduleName = module.ModuleName;
                        string moduleFile = module.FileName;
                        if (string.IsNullOrEmpty(moduleName) || string.IsNullOrEmpty(moduleFile))
                            continue;

                        // The main executable image is not a sideload target.
                        if (string.Equals(moduleFile, procPath, StringComparison.OrdinalIgnoreCase))
                            continue;

                        // KnownDLLs are mapped from the protected section and
                        // cannot be shadowed by an application-directory copy.
                        if (knownDlls.Contains(moduleName)) continue;

                        string residentInBase = Path.Combine(basePath, moduleName);

                        if (!File.Exists(residentInBase))
                        {
                            // Shadow / search-order hijack: the module currently
                            // resolves elsewhere (System32, the CLR dir, a PATH
                            // entry, ...) and is ABSENT from the writable app dir,
                            // so a planted copy there wins the search order. This
                            // is the case the old collector wrongly excluded when
                            // it skipped every System32-loaded module.
                            if (!baseWritable) continue;
                            hijacks.Add(new Hijack
                            {
                                Module = moduleName,
                                LoadedFrom = moduleFile,
                                Method = "shadow",
                                Reason = basePlantTrustee
                            });
                        }
                        else
                        {
                            // Resident in the app dir already: hijackable only if
                            // that on-disk DLL is itself writable by an
                            // unprivileged principal (overwrite in place).
                            string reason = AclHelpers.GetWritableTargetReason(residentInBase, unprivSids);
                            if (!string.IsNullOrEmpty(reason) &&
                                reason.StartsWith("file is writable", StringComparison.OrdinalIgnoreCase))
                            {
                                hijacks.Add(new Hijack
                                {
                                    Module = moduleName,
                                    LoadedFrom = moduleFile,
                                    Method = "overwrite",
                                    Reason = reason
                                });
                            }
                        }
                    }

                    if (hijacks.Count == 0) continue;

                    // ── Owner / privilege attribution ───────────────────────
                    string ownerSid = GetProcessOwnerSid(proc.Id);
                    bool ownerUnknown = string.IsNullOrEmpty(ownerSid);
                    bool runsAsSelf = !ownerUnknown && !string.IsNullOrEmpty(currentUserSid) &&
                                      string.Equals(ownerSid, currentUserSid, StringComparison.OrdinalIgnoreCase);
                    bool ownerSystem = string.Equals(ownerSid, "S-1-5-18", StringComparison.OrdinalIgnoreCase);
                    bool ownerPrivileged = ownerSystem ||
                        string.Equals(ownerSid, "S-1-5-19", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(ownerSid, "S-1-5-20", StringComparison.OrdinalIgnoreCase) ||
                        (ownerSid != null && ownerSid.EndsWith("-500", StringComparison.OrdinalIgnoreCase));

                    // Self-owned, same-privilege processes cross no privilege
                    // boundary (a foothold/persistence vector, not escalation),
                    // so they are recorded at LOW. A privileged owner — or one we
                    // cannot even open, a strong signal it outranks us — is HIGH.
                    string severity = (runsAsSelf && !ownerPrivileged) ? "LOW" : "HIGH";

                    var methods = new HashSet<string>();
                    var dllNames = new List<string>();
                    foreach (var h in hijacks) { methods.Add(h.Method); dllNames.Add(h.Module); }
                    string first = hijacks[0].Module;

                    string nid = graph.NewId("process", proc.Id.ToString());
                    graph.AddNode(nid, new[] { "PHProcess" }, new Dictionary<string, object>
                    {
                        { "name", $"{proc.ProcessName}.exe @ {graph.Hostname}" },
                        { "process_id", proc.Id },
                        { "executable_path", procPath },
                        { "writable_base_path", basePath },
                        { "hijackable_dll", first },
                        { "hijackable_dlls", string.Join(", ", dllNames) },
                        { "hijackable_dll_count", hijacks.Count },
                        { "hijack_methods", string.Join(", ", methods) },
                        { "process_owner_sid", ownerUnknown ? "unknown" : ownerSid },
                        { "runs_as_current_user", runsAsSelf },
                        { "owner_privileged", ownerPrivileged },
                        { "owner_unknown", ownerUnknown },
                        { "hostname", graph.Hostname }
                    });

                    graph.AddEdge(currentUserId, nid, "PHCanSideload", new Dictionary<string, object>
                    {
                        { "module", first },
                        { "modules", string.Join(", ", dllNames) },
                        { "methods", string.Join(", ", methods) },
                        { "technique", "DLL Sideloading" },
                        { "mitre", "T1574.002" },
                        { "severity", severity }
                    });

                    // Escalation edge only when the target is confirmed SYSTEM.
                    if (ownerSystem)
                    {
                        graph.AddEdge(nid, systemNodeId, "PHExecutesAs", new Dictionary<string, object>
                        {
                            { "technique", "DLL sideload into SYSTEM-owned process" }
                        });
                    }

                    string ownerLabel = ownerUnknown ? "owner not readable (likely privileged)"
                        : runsAsSelf ? "runs as current user (no privilege gain)"
                        : ownerSystem ? "runs as SYSTEM"
                        : ownerPrivileged ? "runs as a privileged account"
                        : $"runs as {ownerSid}";

                    graph.AddFinding("ProcHijack", severity,
                        $"DLL sideloading in '{proc.ProcessName}' (PID {proc.Id}, {ownerLabel}): " +
                        $"{string.Join(", ", dllNames)} via {string.Join("/", methods)} in {basePath}",
                        $"Place/overwrite the DLL in {basePath}; it loads into a process that {ownerLabel}.");
                    count++;
                }
                catch
                {
                    // Access denied is expected for processes the scanning token
                    // cannot open (typically higher-privilege ones).
                }
            }

            Logger.Status($"Found {count} process(es) vulnerable to DLL sideloading", count > 0 ? "finding" : "info");
        }

        /// <summary>
        /// Returns the unprivileged trustee that can create a new file in the
        /// directory (plant capability), or null if none can.
        /// </summary>
        private static string DirPlantTrustee(string dirPath, ISet<string> unprivSids)
        {
            try
            {
                string probe = Path.Combine(dirPath, "__ph_plant_probe__.dll");
                string reason = AclHelpers.GetWritableTargetReason(probe, unprivSids);
                if (string.IsNullOrEmpty(reason)) return null;
                int idx = reason.IndexOf("created by ", StringComparison.OrdinalIgnoreCase);
                return idx >= 0 ? reason.Substring(idx + "created by ".Length) : reason;
            }
            catch { return null; }
        }

        private static string SafeCurrentUserSid()
        {
            try
            {
                using (var id = WindowsIdentity.GetCurrent())
                    return id.User?.Value;
            }
            catch { return null; }
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        private static string GetProcessOwnerSid(int pid)
        {
            const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
            const uint TOKEN_QUERY = 0x0008;
            IntPtr proc = IntPtr.Zero, token = IntPtr.Zero;
            try
            {
                proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
                if (proc == IntPtr.Zero) return "";
                if (!OpenProcessToken(proc, TOKEN_QUERY, out token) || token == IntPtr.Zero) return "";
                using (var id = new WindowsIdentity(token))
                    return id.User?.Value ?? "";
            }
            catch { return ""; }
            finally
            {
                if (token != IntPtr.Zero) CloseHandle(token);
                if (proc != IntPtr.Zero) CloseHandle(proc);
            }
        }

        private HashSet<string> GetKnownDlls()
        {
            var knownDlls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(@"System\CurrentControlSet\Control\Session Manager\KnownDLLs");
                if (key != null)
                {
                    foreach (var name in key.GetValueNames())
                    {
                        var val = key.GetValue(name)?.ToString();
                        if (!string.IsNullOrEmpty(val) && val.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                        {
                            knownDlls.Add(val);
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Failed to read KnownDLLs: {ex.Message}", "warn");
            }
            return knownDlls;
        }
    }
}
