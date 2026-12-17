using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using Microsoft.Win32;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    /// <summary>
    /// Implements Check 31: Process-level DLL Hijacking (Sideloading).
    /// Reproduces the logic of PowerUp's Invoke-FindDLLHijack.
    /// </summary>
    public class ProcessCollector : ICollector
    {
        public string Name => "Processes";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Checking for process DLL hijacking (sideloading)...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemNodeId = graph.NewId("target", "SYSTEM");

            var knownDlls = GetKnownDlls();
            var processes = Process.GetProcesses();

            foreach (var proc in processes)
            {
                try
                {
                    string procPath = proc.MainModule?.FileName;
                    if (string.IsNullOrEmpty(procPath)) continue;

                    string basePath = Path.GetDirectoryName(procPath);
                    if (string.IsNullOrEmpty(basePath) || !Directory.Exists(basePath)) continue;

                    // If the base directory is not writable, no hijacking possible at this level
                    if (!AclHelpers.TestWritableAcl(basePath)) continue;

                    var modules = proc.Modules;
                    foreach (ProcessModule module in modules)
                    {
                        string moduleName = module.ModuleName;
                        if (string.IsNullOrEmpty(moduleName)) continue;

                        // Skip KnownDLLs
                        if (knownDlls.Contains(moduleName)) continue;

                        // Skip System32 DLLs
                        if (module.FileName.StartsWith(Environment.SystemDirectory, StringComparison.OrdinalIgnoreCase)) continue;

                        // Check if the module exists in the base path
                        string targetModulePath = Path.Combine(basePath, moduleName);
                        if (!File.Exists(targetModulePath))
                        {
                            // Hijack possible!
                            string nid = graph.NewId("process", proc.Id.ToString());
                            graph.AddNode(nid, new[] { "PHProcess" }, new Dictionary<string, object>
                            {
                                { "name", $"{proc.ProcessName}.exe @ {graph.Hostname}" },
                                { "process_id", proc.Id },
                                { "executable_path", procPath },
                                { "writable_base_path", basePath },
                                { "hijackable_dll", moduleName },
                                { "hostname", graph.Hostname }
                            });

                            graph.AddEdge(currentUserId, nid, "PHCanSideload", new Dictionary<string, object>
                            {
                                { "module", moduleName },
                                { "technique", "DLL Sideloading" },
                                { "mitre", "T1574.002" }
                            });

                            // If process runs as SYSTEM, add a direct path to SYSTEM
                            // Note: Getting process owner in C# can be tricky without WMI or OpenProcessToken
                            // For now we check if it's a common system process name or just flag it
                            graph.AddFinding("ProcHijack", "HIGH", $"DLL Sideloading in '{proc.ProcessName}' (PID {proc.Id}): {moduleName} can be placed in {basePath}", $"Place a malicious {moduleName} in {basePath}");
                            count++;
                            break; // One hijack per process is enough to flag it
                        }
                    }
                }
                catch
                {
                    // Access denied is common for system processes
                }
            }

            Logger.Status($"Found {count} process(es) vulnerable to DLL sideloading", count > 0 ? "finding" : "info");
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
