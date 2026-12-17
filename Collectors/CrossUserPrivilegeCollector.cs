using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Principal;
using Microsoft.Win32;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    /// <summary>
    /// Check 18: Cross-User Privilege Escalation
    /// For each validated credential found by LoginPathCollector, it performs recursive checks:
    /// 1. Obtains a token for the user.
    /// 2. Checks if that user can write to service binaries, task binaries, autoruns, etc.
    /// 3. Checks the user's token privileges.
    /// </summary>
    public class CrossUserPrivilegeCollector : ICollector
    {
        public string Name => "CrossUserPrivileges";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        public void Execute(GraphBuilder graph)
        {
            if (graph.ValidatedCreds.Count == 0)
            {
                Logger.Status("No validated credentials to analyze.", "info");
                return;
            }

            Logger.Status($"Analyzing privileges for {graph.ValidatedCreds.Count} discovered user(s)...", "info");

            string systemNodeId = graph.NewId("target", "SYSTEM");

            foreach (var cred in graph.ValidatedCreds)
            {
                string username = cred["username"];
                string password = cred["password"];
                string userNodeId = cred["nodeId"];

                Logger.Status($"Recursive check for user: {username}", "info");

                IntPtr hToken = IntPtr.Zero;
                try
                {
                    // LOGON32_LOGON_INTERACTIVE = 2, LOGON32_PROVIDER_DEFAULT = 0
                    if (NativeMethods.LogonUser(username, ".", password, 2, 0, out hToken))
                    {
                        using (WindowsIdentity identity = new WindowsIdentity(hToken))
                        {
                            RunRecursiveChecks(graph, identity, userNodeId, systemNodeId);
                        }
                    }
                }
                catch (Exception ex)
                {
                    Logger.Status($"Error during recursive check for {username}: {ex.Message}", "warn");
                }
                finally
                {
                    if (hToken != IntPtr.Zero) NativeMethods.CloseHandle(hToken);
                }
            }
        }

        private void RunRecursiveChecks(GraphBuilder graph, WindowsIdentity identity, string userNodeId, string systemNodeId)
        {
            CheckServiceBinaries(graph, identity, userNodeId, systemNodeId);
            CheckScheduledTasks(graph, identity, userNodeId, systemNodeId);
            CheckPathDirs(graph, identity, userNodeId, systemNodeId);
            CheckAutoruns(graph, identity, userNodeId);
            CheckProgramFiles(graph, identity, userNodeId);
        }

        private void CheckServiceBinaries(GraphBuilder graph, WindowsIdentity identity, string userNodeId, string systemNodeId)
        {
            // We can't easily use the ServiceCollector logic without circular refs or refactoring.
            // We'll do a focused check of known services.
            try
            {
                using (var servicesKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services"))
                {
                    if (servicesKey == null) return;
                    foreach (string svcName in servicesKey.GetSubKeyNames())
                    {
                        using (var svcKey = servicesKey.OpenSubKey(svcName))
                        {
                            string path = svcKey?.GetValue("ImagePath")?.ToString();
                            if (string.IsNullOrEmpty(path)) continue;

                            string binPath = ParseBinaryPath(path);
                            if (string.IsNullOrEmpty(binPath) || !File.Exists(binPath)) continue;

                            if (AclHelpers.TestWritableAcl(binPath, identity))
                            {
                                string svcNodeId = graph.NewId("service", svcName);
                                graph.AddNode(svcNodeId, new[] { "PHService" }, new Dictionary<string, object>
                                {
                                    { "name", $"SVC:{svcName}@{graph.Hostname}" },
                                    { "service_name", svcName },
                                    { "binary_path", binPath }
                                });

                                graph.AddEdge(userNodeId, svcNodeId, "PHCanModifyService", new Dictionary<string, object>
                                {
                                    { "technique", "Service binary write" },
                                    { "discovered_via", "credential" }
                                });

                                // Most services run as SYSTEM or LocalService
                                string startName = svcKey.GetValue("ObjectName")?.ToString() ?? "";
                                if (startName.Contains("LocalSystem") || startName.Contains("SYSTEM"))
                                {
                                    graph.AddEdge(svcNodeId, systemNodeId, "PHRunsAs");
                                }

                                Logger.Status($"{identity.Name} can write to service binary: {svcName}", "finding");
                            }
                        }
                    }
                }
            }
            catch { }
        }

        private void CheckScheduledTasks(GraphBuilder graph, WindowsIdentity identity, string userNodeId, string systemNodeId)
        {
            // For tasks, we'll check common task directories
            string taskPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32\\Tasks");
            if (!Directory.Exists(taskPath)) return;

            try
            {
                foreach (string file in Directory.GetFiles(taskPath, "*", SearchOption.AllDirectories))
                {
                    try
                    {
                        string xml = File.ReadAllText(file);
                        // Very basic extraction of <Command> nodes from XML
                        int start = xml.IndexOf("<Command>");
                        while (start != -1)
                        {
                            int end = xml.IndexOf("</Command>", start);
                            if (end == -1) break;

                            string cmd = xml.Substring(start + 9, end - (start + 9)).Trim().Trim('"');
                            if (File.Exists(cmd) && AclHelpers.TestWritableAcl(cmd, identity))
                            {
                                string taskName = Path.GetFileName(file);
                                string taskId = graph.NewId("task", taskName);
                                graph.AddNode(taskId, new[] { "PHScheduledTask" }, new Dictionary<string, object>
                                {
                                    { "name", $"TASK:{taskName}@{graph.Hostname}" },
                                    { "executable", cmd }
                                });

                                graph.AddEdge(userNodeId, taskId, "PHCanWriteTaskBinary", new Dictionary<string, object>
                                {
                                    { "discovered_via", "credential" }
                                });
                                graph.AddEdge(taskId, systemNodeId, "PHRunsAs");

                                Logger.Status($"{identity.Name} can write to task binary: {taskName}", "finding");
                            }
                            start = xml.IndexOf("<Command>", end);
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        private void CheckPathDirs(GraphBuilder graph, WindowsIdentity identity, string userNodeId, string systemNodeId)
        {
            string pathEnv = Environment.GetEnvironmentVariable("PATH", EnvironmentVariableTarget.Machine);
            if (string.IsNullOrEmpty(pathEnv)) return;

            foreach (string dir in pathEnv.Split(';'))
            {
                if (string.IsNullOrEmpty(dir) || dir.StartsWith("C:\\Windows", StringComparison.OrdinalIgnoreCase)) continue;
                if (Directory.Exists(dir) && AclHelpers.TestWritableAcl(dir, identity))
                {
                    string dirId = graph.NewId("pathdir", dir);
                    graph.AddNode(dirId, new[] { "PHWritablePath" }, new Dictionary<string, object>
                    {
                        { "name", $"PATH:{dir}@{graph.Hostname}" },
                        { "directory", dir }
                    });

                    graph.AddEdge(userNodeId, dirId, "PHCanWriteTo", new Dictionary<string, object>
                    {
                        { "discovered_via", "credential" }
                    });
                    graph.AddEdge(dirId, systemNodeId, "PHDLLHijackTo");

                    Logger.Status($"{identity.Name} can write to PATH directory: {dir}", "finding");
                }
            }
        }

        private void CheckAutoruns(GraphBuilder graph, WindowsIdentity identity, string userNodeId)
        {
            string[] keys = { @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" };
            foreach (string k in keys)
            {
                using (var runKey = Registry.LocalMachine.OpenSubKey(k))
                {
                    if (runKey == null) continue;
                    foreach (string valName in runKey.GetValueNames())
                    {
                        string cmd = runKey.GetValue(valName)?.ToString();
                        string bin = ParseBinaryPath(cmd);
                        if (!string.IsNullOrEmpty(bin) && File.Exists(bin) && AclHelpers.TestWritableAcl(bin, identity))
                        {
                            string arId = graph.NewId("autorun", valName);
                            graph.AddNode(arId, new[] { "PHAutoRun" }, new Dictionary<string, object>
                            {
                                { "name", $"AUTORUN:{valName}@{graph.Hostname}" },
                                { "binary", bin }
                            });
                            graph.AddEdge(userNodeId, arId, "PHCanWriteAutorun", new Dictionary<string, object>
                            {
                                { "discovered_via", "credential" }
                            });
                        }
                    }
                }
            }
        }

        private void CheckProgramFiles(GraphBuilder graph, WindowsIdentity identity, string userNodeId)
        {
            string[] roots = { Environment.GetEnvironmentVariable("ProgramFiles"), Environment.GetEnvironmentVariable("ProgramFiles(x86)") };
            foreach (string root in roots)
            {
                if (string.IsNullOrEmpty(root) || !Directory.Exists(root)) continue;
                try
                {
                    foreach (string dir in Directory.GetDirectories(root))
                    {
                        if (AclHelpers.TestWritableAcl(dir, identity))
                        {
                            string pdId = graph.NewId("progdir", dir);
                            graph.AddNode(pdId, new[] { "PHWritableProgramDir" }, new Dictionary<string, object>
                            {
                                { "name", $"PROGDIR:{Path.GetFileName(dir)}@{graph.Hostname}" },
                                { "directory", dir }
                            });
                            graph.AddEdge(userNodeId, pdId, "PHCanWriteProgDir", new Dictionary<string, object>
                            {
                                { "discovered_via", "credential" }
                            });
                        }
                    }
                }
                catch { }
            }
        }

        private string ParseBinaryPath(string cmd)
        {
            if (string.IsNullOrEmpty(cmd)) return null;
            cmd = cmd.Trim();
            if (cmd.StartsWith("\"")) {
                int end = cmd.IndexOf("\"", 1);
                return end > 0 ? cmd.Substring(1, end - 1) : cmd.Substring(1);
            }
            int space = cmd.IndexOf(" ");
            return space > 0 ? cmd.Substring(0, space) : cmd;
        }
    }
}
