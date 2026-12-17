using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors.InterestingFiles
{
    public class InterestingFilesCollector : ICollector
    {
        public string Name => "InterestingFiles";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        public void Execute(GraphBuilder graph)
        {
            CheckRegistryHiveBackups(graph);
            CheckLinuxShells(graph);
            CheckRecycleBin(graph);
        }

        private void CheckRegistryHiveBackups(GraphBuilder graph)
        {
            Logger.Status("Checking for registry hive backups (SAM/SECURITY/SYSTEM)...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemNodeId = graph.NewId("target", "SYSTEM");

            try
            {
                string systemRoot = Environment.GetEnvironmentVariable("SystemRoot");
                if (string.IsNullOrEmpty(systemRoot)) return;

                string systemDirectory = Environment.Is64BitOperatingSystem && !Environment.Is64BitProcess
                    ? "Sysnative"
                    : "System32";

                string[] hiveNames = { "SAM", "SECURITY", "SYSTEM" };
                var searchLocations = hiveNames
                    .SelectMany(hiveName => new[]
                    {
                        $@"{systemRoot}\repair\{hiveName}",
                        $@"{systemRoot}\{systemDirectory}\config\RegBack\{hiveName}",
                    })
                    .ToArray();

                foreach (string path in searchLocations)
                {
                    if (!File.Exists(path)) continue;

                    bool readable = false;
                    try
                    {
                        using (File.OpenRead(path)) { }
                        readable = true;
                    }
                    catch { }

                    if (!readable) continue;

                    string hiveName = Path.GetFileName(path);
                    string nid = graph.NewId("hiveback", path);
                    graph.AddNode(nid, new[] { "PHRegistryHiveBackup" }, new Dictionary<string, object>
                    {
                        { "name", $"HIVEBACK:{hiveName}@{graph.Hostname}" },
                        { "file_path", path },
                        { "hive_name", hiveName },
                        { "hostname", graph.Hostname }
                    });

                    graph.AddEdge(currentUserId, nid, "PHCanReadHiveBackup", new Dictionary<string, object>
                    {
                        { "file_path", path },
                        { "mitre", "T1003.002" },
                        { "severity", "HIGH" }
                    });

                    graph.AddEdge(nid, systemNodeId, "PHContainsCredentials", new Dictionary<string, object>
                    {
                        { "hive", hiveName }
                    });

                    graph.AddFinding("HiveBackup", "HIGH",
                        $"Readable registry hive backup: {path}",
                        $"Extract hashes: secretsdump.py -sam SAM -security SECURITY -system SYSTEM LOCAL");
                    count++;
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Error checking registry hive backups: {ex.Message}", "warn");
            }

            Logger.Status($"Found {count} accessible registry hive backup(s)", count > 0 ? "finding" : "info");
        }

        private void CheckLinuxShells(GraphBuilder graph)
        {
            Logger.Status("Checking for WSL/bash availability...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);

            try
            {
                string drive = Environment.GetEnvironmentVariable("SystemDrive");
                if (string.IsNullOrEmpty(drive)) return;

                string[] searchDirs =
                {
                    $@"{drive}\Windows\SysNative\",
                    $@"{drive}\Windows\System32\",
                };

                string[] fileNames = { "wsl.exe", "bash.exe" };

                foreach (string dir in searchDirs)
                {
                    foreach (string fileName in fileNames)
                    {
                        string path = Path.Combine(dir, fileName);
                        if (!File.Exists(path)) continue;

                        string nid = graph.NewId("linuxshell", path);
                        graph.AddNode(nid, new[] { "PHLinuxShell" }, new Dictionary<string, object>
                        {
                            { "name", $"SHELL:{fileName}@{graph.Hostname}" },
                            { "file_path", path },
                            { "shell_type", Path.GetFileNameWithoutExtension(fileName) },
                            { "hostname", graph.Hostname }
                        });

                        graph.AddEdge(currentUserId, nid, "PHCanExecute", new Dictionary<string, object>
                        {
                            { "file_path", path },
                            { "mitre", "T1059.004" },
                            { "severity", "INFO" }
                        });

                        graph.AddFinding("LinuxShell", "INFO",
                            $"Linux shell available: {path}",
                            "Can be used for defense evasion or accessing WSL filesystem");
                        count++;
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Error checking for Linux shells: {ex.Message}", "warn");
            }

            Logger.Status($"Found {count} Linux shell(s) available", count > 0 ? "finding" : "info");
        }

        private void CheckRecycleBin(GraphBuilder graph)
        {
            Logger.Status("Checking recycle bin for recently deleted sensitive files...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);

            try
            {
                int lastDays = 30;
                var startTime = DateTime.Now.AddDays(-lastDays);

                Type shell = Type.GetTypeFromCLSID(new Guid("13709620-C279-11CE-A49E-444553540000"));
                if (shell == null) return;

                object shellObj = Activator.CreateInstance(shell);
                object recycle = shellObj.GetType().InvokeMember("Namespace",
                    System.Reflection.BindingFlags.InvokeMethod, null, shellObj, new object[] { 10 });
                if (recycle == null) { Marshal.ReleaseComObject(shellObj); return; }

                object items = recycle.GetType().InvokeMember("Items",
                    System.Reflection.BindingFlags.InvokeMethod, null, recycle, null);
                object countObj = items.GetType().InvokeMember("Count",
                    System.Reflection.BindingFlags.GetProperty, null, items, null);
                int deletedCount = int.Parse(countObj.ToString());

                string[] sensitiveExtensions = { ".kdbx", ".key", ".pem", ".pfx", ".p12", ".cer",
                    ".ppk", ".rdp", ".vnc", ".config", ".xml", ".ini", ".txt", ".ps1", ".bat",
                    ".cmd", ".vbs", ".sql", ".bak" };

                for (int i = 0; i < deletedCount; i++)
                {
                    try
                    {
                        object item = items.GetType().InvokeMember("Item",
                            System.Reflection.BindingFlags.InvokeMethod, null, items, new object[] { i });
                        object dateDeleted = item.GetType().InvokeMember("ExtendedProperty",
                            System.Reflection.BindingFlags.InvokeMethod, null, item, new object[] { "System.Recycle.DateDeleted" });
                        DateTime modifiedDate = DateTime.Parse(dateDeleted.ToString());

                        if (modifiedDate > startTime)
                        {
                            object name = item.GetType().InvokeMember("Name",
                                System.Reflection.BindingFlags.GetProperty, null, item, null);
                            object path = item.GetType().InvokeMember("Path",
                                System.Reflection.BindingFlags.GetProperty, null, item, null);
                            object size = item.GetType().InvokeMember("Size",
                                System.Reflection.BindingFlags.GetProperty, null, item, null);
                            object deletedFrom = item.GetType().InvokeMember("ExtendedProperty",
                                System.Reflection.BindingFlags.InvokeMethod, null, item, new object[] { "System.Recycle.DeletedFrom" });

                            string fileName = name.ToString();
                            string ext = Path.GetExtension(fileName)?.ToLowerInvariant() ?? "";

                            if (sensitiveExtensions.Any(e => e == ext))
                            {
                                string nid = graph.NewId("recycled", path.ToString());
                                graph.AddNode(nid, new[] { "PHRecycledFile" }, new Dictionary<string, object>
                                {
                                    { "name", $"RECYCLED:{fileName}@{graph.Hostname}" },
                                    { "file_name", fileName },
                                    { "original_path", deletedFrom.ToString() },
                                    { "size", size.ToString() },
                                    { "date_deleted", dateDeleted.ToString() },
                                    { "hostname", graph.Hostname }
                                });

                                graph.AddEdge(currentUserId, nid, "PHCanRecover", new Dictionary<string, object>
                                {
                                    { "mitre", "T1005" },
                                    { "severity", "MEDIUM" }
                                });

                                graph.AddFinding("RecycleBin", "MEDIUM",
                                    $"Sensitive file in recycle bin: {fileName} (deleted from {deletedFrom}, {dateDeleted})",
                                    "Recover from recycle bin — may contain credentials or sensitive data");
                                count++;
                            }
                        }
                        Marshal.ReleaseComObject(item);
                    }
                    catch { }
                }
                Marshal.ReleaseComObject(recycle);
                Marshal.ReleaseComObject(shellObj);
            }
            catch (Exception ex)
            {
                Logger.Status($"Error checking recycle bin: {ex.Message}", "warn");
            }

            Logger.Status($"Found {count} sensitive file(s) in recycle bin", count > 0 ? "finding" : "info");
        }
    }
}
