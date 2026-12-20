using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors.InterestingFiles
{
    public class InterestingFilesCollector : ICollector
    {
        public string Name => "InterestingFiles";
        private const int MaxProfileDepth = 4;
        private const int MaxWalkFiles = 1000;
        private const int MaxWalkDirectories = 500;
        private const int MaxWalkSeconds = 5;
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        public void Execute(GraphBuilder graph)
        {
            CheckRegistryHiveBackups(graph);
            CheckLinuxShells(graph);
            CheckRecycleBin(graph);
            CheckApacheSystemWebRoots(graph);
            CheckHMailServerExposure(graph);
            CheckOutlookDownloads(graph);
            CheckRecentFiles(graph);
            CheckHiddenFilesAndFolders(graph);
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
                    catch (Exception ex)
                    {
                        string code = Logger.ClassifyException(ex);
                        graph.AddDiagnostic("InterestingFiles", "ReadHiveBackup",
                            code, code == "ACCESS_DENIED" ? "WARN" : "ERROR",
                            Logger.SafeExceptionMessage(ex), path);
                    }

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

        private void CheckApacheSystemWebRoots(GraphBuilder graph)
        {
            Logger.Status("Checking XAMPP/WAMP Apache served roots...", "info");
            string systemDrive = Environment.GetEnvironmentVariable("SystemDrive");
            if (string.IsNullOrEmpty(systemDrive)) systemDrive = "C:";
            string currentUserId = graph.NewId("user", Environment.UserName);
            int count = 0;

            try
            {
                CheckApacheLayout(graph, currentUserId, "XAMPP",
                    systemDrive + @"\xampp\htdocs",
                    systemDrive + @"\xampp\apache\bin\httpd.exe",
                    systemDrive + @"\xampp\apache\conf\httpd.conf",
                    new[] { "Apache2.4", "Apache2.2", "Apache2" }, ref count);

                foreach (string layout in new[] { "wamp64", "wamp" })
                {
                    string installDir = systemDrive + @"\" + layout;
                    string root = installDir + @"\www";
                    if (!Directory.Exists(root)) continue;

                    foreach (string serviceName in new[] { "wampapache64", "wampapache" })
                    {
                        foreach (RegistryView view in new[]
                        {
                            RegistryView.Registry64,
                            RegistryView.Registry32
                        })
                        using (var baseKey = RegistryKey.OpenBaseKey(
                            RegistryHive.LocalMachine, view))
                        using (var key = baseKey.OpenSubKey(
                            @"SYSTEM\CurrentControlSet\Services\" + serviceName))
                        {
                            if (key == null) continue;
                            string imagePath = key.GetValue("ImagePath")?.ToString();
                            Match match = Regex.Match(imagePath ?? "",
                                @"([A-Z]:\\[^""]+?\\bin\\apache\\apache[^\\]+\\bin\\httpd\.exe)",
                                RegexOptions.IgnoreCase);
                            if (!match.Success) continue;

                            string exe = match.Groups[1].Value.Trim('"');
                            string apacheHome = Path.GetDirectoryName(Path.GetDirectoryName(exe));
                            string config = Path.Combine(apacheHome, @"conf\httpd.conf");
                            CheckApacheLayout(graph, currentUserId, "WAMP",
                                root, exe, config,
                                new[] { serviceName }, ref count);
                            break;
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Apache root inventory error: {ex.Message}", "warn");
            }

            Logger.Status($"Found {count} Apache served root candidate(s)",
                count > 0 ? "finding" : "info");
        }

        private void CheckApacheLayout(GraphBuilder graph, string currentUserId,
            string layout, string root, string executable, string configPath,
            string[] serviceNames, ref int count)
        {
            if (!Directory.Exists(root) || !File.Exists(executable) || !File.Exists(configPath))
                return;

            AclHelpers.EffectiveWriteAssessment assessment =
                AclHelpers.AssessEffectiveWrite(root);
            bool writable = assessment.EffectiveWritable;
            string configuredRoot = null;
            try
            {
                if (new FileInfo(configPath).Length <= 128 * 1024)
                {
                    string config = File.ReadAllText(configPath);
                    Match match = Regex.Match(config,
                        @"(?m)^\s*DocumentRoot\s+[""']([^""']+)[""']",
                        RegexOptions.IgnoreCase);
                    if (match.Success)
                        configuredRoot = match.Groups[1].Value.Trim().Replace("/", "\\");
                }
            }
            catch (Exception ex)
            {
                graph.AddDiagnostic(Name, "ReadApacheConfig",
                    Logger.ClassifyException(ex), "WARN",
                    Logger.SafeExceptionMessage(ex), configPath);
            }

            if (!string.IsNullOrEmpty(configuredRoot) &&
                !configuredRoot.TrimEnd('\\').Equals(root.TrimEnd('\\'),
                    StringComparison.OrdinalIgnoreCase))
                return;

            string serviceName = "";
            foreach (string name in serviceNames)
            {
                foreach (RegistryView view in new[]
                {
                    RegistryView.Registry64,
                    RegistryView.Registry32
                })
                using (var baseKey = RegistryKey.OpenBaseKey(
                    RegistryHive.LocalMachine, view))
                using (var key = baseKey.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Services\" + name))
                {
                    if (key != null)
                    {
                        serviceName = name;
                        break;
                    }
                }
            }

            string nodeId = graph.NewId("apacheroot", root);
            var properties = new Dictionary<string, object>
            {
                { "name", $"APACHE:{layout}:{root}@{graph.Hostname}".ToUpperInvariant() },
                { "layout", layout },
                { "root", root },
                { "config", configPath },
                { "executable", executable },
                { "service", serviceName },
                { "matching_allow", assessment.MatchingAllow },
                { "matching_deny", assessment.MatchingDeny },
                { "acl_reason", assessment.Reason },
                { "reparse_point", assessment.ReparsePoint },
                { "hostname", graph.Hostname }
            };
            EvidenceProperties.Add(properties,
                Directory.Exists(root),
                !string.IsNullOrEmpty(serviceName),
                writable,
                File.Exists(executable),
                string.IsNullOrEmpty(serviceName));
            graph.AddNode(nodeId, new[] { "PHWebServedRoot" },
                properties);
            graph.AddEdge(currentUserId, nodeId, writable
                ? "PHCanWriteServedRoot" : "PHCanReadServedRoot",
                new Dictionary<string, object>
                {
                    { "mitre", "T1505.003" },
                    { "severity", writable ? "HIGH" : "INFO" }
                });
            graph.AddFinding("ApacheServedRoot",
                writable ? "HIGH" : "MEDIUM",
                $"{layout} Apache served root{(writable ? " is writable" : " found")}: {root}",
                "A writable served root may permit server-side content execution under the Apache service account.");
            count++;
        }

        private void CheckHMailServerExposure(GraphBuilder graph)
        {
            Logger.Status("Checking hMailServer configuration/database exposure...", "info");
            string currentUserId = graph.NewId("user", Environment.UserName);
            int count = 0;

            foreach (string root in new[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                Environment.GetEnvironmentVariable("ProgramW6432")
            }.Where(p => !string.IsNullOrEmpty(p)).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                CheckHMailInstall(graph, currentUserId, Path.Combine(root, "hMailServer"),
                    false, ref count);
            }

            string commonData = Environment.GetFolderPath(
                Environment.SpecialFolder.CommonApplicationData);
            if (!string.IsNullOrEmpty(commonData))
                CheckHMailInstall(graph, currentUserId,
                    Path.Combine(commonData, "hMailServer"), true, ref count);

            Logger.Status($"Found {count} readable hMailServer exposure(s)",
                count > 0 ? "finding" : "info");
        }

        private void CheckHMailInstall(GraphBuilder graph, string currentUserId,
            string install, bool programDataLayout, ref int count)
        {
            if (!Directory.Exists(install)) return;
            string ini = programDataLayout
                ? Path.Combine(install, "hMailServer.ini")
                : Path.Combine(install, @"Bin\hMailServer.ini");

            if (!File.Exists(ini)) return;
            bool iniReadable = CanReadFile(ini);
            string iniText = iniReadable ? File.ReadAllText(ini) : "";
            bool adminHash = Regex.IsMatch(iniText,
                @"(?m)^\s*AdministratorPassword\s*=.+", RegexOptions.IgnoreCase);

            string databaseFolder = null;
            Match folderMatch = Regex.Match(iniText,
                @"(?ms)^\[Directories\]\s*(?:.*?^DatabaseFolder\s*=\s*(.+)$)",
                RegexOptions.IgnoreCase | RegexOptions.Multiline);
            if (folderMatch.Success) databaseFolder = folderMatch.Groups[1].Value.Trim();
            if (string.IsNullOrEmpty(databaseFolder)) databaseFolder = "Database";

            string database = Path.IsPathRooted(databaseFolder)
                ? Path.Combine(databaseFolder, "hMailServer.sdf")
                : Path.Combine(install, databaseFolder, "hMailServer.sdf");
            bool dbReadable = CanReadFile(database);
            if (!iniReadable && !dbReadable) return;

            string nodeId = graph.NewId("hmail", install);
            var properties = new Dictionary<string, object>
            {
                { "name", $"HMAILSERVER:{install}@{graph.Hostname}".ToUpperInvariant() },
                { "ini", ini },
                { "database", database },
                { "ini_readable", iniReadable },
                { "database_readable", dbReadable },
                { "administrator_password_present", adminHash },
                { "hostname", graph.Hostname }
            };
            EvidenceProperties.Add(properties,
                iniReadable || dbReadable,
                Directory.Exists(install),
                false,
                false,
                !iniReadable && dbReadable);
            graph.AddNode(nodeId, new[] { "PHSensitiveApplication" },
                properties);
            graph.AddEdge(currentUserId, nodeId, "PHCanReadSensitiveConfig",
                new Dictionary<string, object>
                {
                    { "mitre", "T1552.001" },
                    { "severity", "HIGH" }
                });
            graph.AddFinding("HMailServerExposure", "HIGH",
                $"Readable hMailServer configuration/database at {install}",
                "Review hMailServer.ini and hMailServer.sdf for administrator and mailbox credential data.");
            count++;
        }

        private void CheckOutlookDownloads(GraphBuilder graph)
        {
            Logger.Status("Checking Outlook Content.Outlook download folders...", "info");
            string currentUserId = graph.NewId("user", Environment.UserName);
            string usersRoot = Path.Combine(
                Environment.GetEnvironmentVariable("SystemDrive") ?? "C:", "Users");
            int count = 0;

            var roots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (Directory.Exists(usersRoot))
            {
                foreach (string profile in Directory.GetDirectories(usersRoot))
                    roots.Add(Path.Combine(profile,
                        @"AppData\Local\Microsoft\Windows\INetCache\Content.Outlook"));
            }

            foreach (string root in roots)
            {
                if (!Directory.Exists(root)) continue;
                foreach (string file in BoundedEnumerateFiles(graph, root, "*", 100,
                    MaxWalkSeconds, MaxProfileDepth))
                {
                    AddRecentOrDownloadNode(graph, currentUserId, "OutlookDownload",
                        file, "T1114.001", ref count);
                    if (count >= 100) break;
                }
                if (count >= 100) break;
            }

            Logger.Status($"Found {count} Outlook downloaded file(s)",
                count > 0 ? "finding" : "info");
        }

        private void CheckRecentFiles(GraphBuilder graph)
        {
            Logger.Status("Checking Windows recent-file shortcuts...", "info");
            string currentUserId = graph.NewId("user", Environment.UserName);
            string usersRoot = Path.Combine(
                Environment.GetEnvironmentVariable("SystemDrive") ?? "C:", "Users");
            DateTime cutoff = DateTime.Now.AddDays(-7);
            int count = 0;

            var roots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string appData = Environment.GetFolderPath(
                Environment.SpecialFolder.ApplicationData);
            if (!string.IsNullOrEmpty(appData))
                roots.Add(Path.Combine(appData, @"Microsoft\Windows\Recent"));
            if (Directory.Exists(usersRoot))
            {
                foreach (string profile in Directory.GetDirectories(usersRoot))
                    roots.Add(Path.Combine(profile,
                        @"AppData\Roaming\Microsoft\Windows\Recent"));
            }

            Type shellType = Type.GetTypeFromCLSID(
                new Guid("F935DC22-1CF0-11d0-ADB9-00C04FD58A0B"));
            object shell = shellType == null ? null : Activator.CreateInstance(shellType);
            try
            {
                foreach (string root in roots)
                {
                    if (!Directory.Exists(root)) continue;
                    foreach (string link in BoundedEnumerateFiles(graph, root, "*.lnk", 70,
                        MaxWalkSeconds, MaxProfileDepth))
                    {
                        try
                        {
                            if (File.GetLastAccessTime(link) < cutoff) continue;
                            string target = null;
                            if (shell != null)
                            {
                                object shortcut = shell.GetType().InvokeMember(
                                    "CreateShortcut", System.Reflection.BindingFlags.InvokeMethod,
                                    null, shell, new object[] { link });
                                object targetValue = shortcut.GetType().InvokeMember(
                                    "TargetPath", System.Reflection.BindingFlags.GetProperty,
                                    null, shortcut, null);
                                target = targetValue?.ToString();
                                Marshal.ReleaseComObject(shortcut);
                            }
                            if (string.IsNullOrWhiteSpace(target)) continue;

                            string nodeId = graph.NewId("recentfile", target + "|" + link);
                            var properties = new Dictionary<string, object>
                            {
                                { "name", $"RECENT:{Path.GetFileName(target)}@{graph.Hostname}".ToUpperInvariant() },
                                { "target", target },
                                { "shortcut", link },
                                { "last_accessed", File.GetLastAccessTime(link).ToString("yyyy-MM-dd HH:mm:ss") },
                                { "hostname", graph.Hostname }
                            };
                            AclHelpers.EffectiveWriteAssessment assessment =
                                AclHelpers.AssessEffectiveWrite(link);
                            EvidenceProperties.Add(properties,
                                CanReadFile(link),
                                true,
                                assessment.EffectiveWritable,
                                false,
                                false);
                            properties["matching_allow"] = assessment.MatchingAllow;
                            properties["matching_deny"] = assessment.MatchingDeny;
                            properties["acl_reason"] = assessment.Reason;
                            graph.AddNode(nodeId, new[] { "PHRecentFile" }, properties);
                            graph.AddEdge(currentUserId, nodeId, "PHHasRecentFile",
                                new Dictionary<string, object>
                                {
                                    { "mitre", "T1083" }
                                });
                            graph.AddFinding("RecentFile", "INFO",
                                $"Recent file target: {target}",
                                "Review the shortcut target for sensitive or credential-bearing documents.");
                            count++;
                            if (count >= 70) break;
                        }
                        catch (Exception ex)
                        {
                            graph.AddDiagnostic(Name, "ParseRecentShortcut",
                                Logger.ClassifyException(ex), "WARN",
                                Logger.SafeExceptionMessage(ex), link);
                        }
                    }
                    if (count >= 70) break;
                }
            }
            finally
            {
                if (shell != null) Marshal.ReleaseComObject(shell);
            }

            Logger.Status($"Found {count} recent-file shortcut(s)",
                count > 0 ? "finding" : "info");
        }

        private void CheckHiddenFilesAndFolders(GraphBuilder graph)
        {
            Logger.Status("Searching hidden files and folders under user profiles...", "info");
            string systemDrive = Environment.GetEnvironmentVariable("SystemDrive") ?? "C:";
            string usersRoot = Path.Combine(systemDrive, "Users");
            string currentUserId = graph.NewId("user", Environment.UserName);
            int count = 0;

            var excludedFolders = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "accountpictures", "appdata", "application data", "cookies", "desktop",
                "documents", "intelgraphicsprofiles", "libraries", "local settings",
                "my documents", "nethood", "printhood", "recent", "sendto",
                "start menu", "templates"
            };
            var excludedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "cache.bin", "container.dat", "desktop.ini", "iconcache.db",
                "ntuser.ini", "ntuser.dat", "thumbs.db"
            };
            var excludedExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                ".blf", ".igpi", ".regtrans-ms", ".search-ms", ".suo"
            };

            if (!Directory.Exists(usersRoot))
            {
                Logger.Status("No hidden files/folders found", "info");
                return;
            }

            foreach (string profile in Directory.GetDirectories(usersRoot))
            {
                foreach (string path in BoundedEnumeratePaths(graph, profile, 250,
                    MaxWalkSeconds, MaxProfileDepth))
                {
                    try
                    {
                        FileAttributes attributes = File.GetAttributes(path);
                        if (!attributes.HasFlag(FileAttributes.Hidden)) continue;

                        string extension = Path.GetExtension(path);
                        string name = Path.GetFileName(path);
                        string folderName = Path.GetFileName(Path.GetDirectoryName(path));
                        if (excludedExtensions.Contains(extension) ||
                            excludedNames.Contains(name) ||
                            excludedFolders.Contains(folderName) ||
                            path.IndexOf("\\Microsoft\\", StringComparison.OrdinalIgnoreCase) >= 0)
                            continue;

                        AddRecentOrDownloadNode(graph, currentUserId, "HiddenItem",
                            path, "T1564.001", ref count);
                        if (count >= 250) break;
                    }
                    catch (Exception ex)
                    {
                        graph.AddDiagnostic(Name, "InspectHiddenItem",
                            Logger.ClassifyException(ex), "WARN",
                            Logger.SafeExceptionMessage(ex), path);
                    }
                }
                if (count >= 250) break;
            }

            Logger.Status($"Found {count} hidden file/folder item(s)",
                count > 0 ? "finding" : "info");
        }

        private void AddRecentOrDownloadNode(GraphBuilder graph, string currentUserId,
            string source, string path, string mitre, ref int count)
        {
            string nodeId = graph.NewId(source.ToLowerInvariant(), path);
            var properties = new Dictionary<string, object>
            {
                { "name", $"{source}:{Path.GetFileName(path)}@{graph.Hostname}".ToUpperInvariant() },
                { "path", path },
                { "source", source },
                { "hostname", graph.Hostname }
            };
            AclHelpers.EffectiveWriteAssessment assessment =
                AclHelpers.AssessEffectiveWrite(path);
            EvidenceProperties.Add(properties,
                CanReadFile(path),
                true,
                assessment.EffectiveWritable,
                false,
                false);
            properties["matching_allow"] = assessment.MatchingAllow;
            properties["matching_deny"] = assessment.MatchingDeny;
            properties["acl_reason"] = assessment.Reason;
            graph.AddNode(nodeId,
                source == "OutlookDownload" ? new[] { "PHOutlookDownload" }
                    : new[] { "PHHiddenItem" },
                properties);
            graph.AddEdge(currentUserId, nodeId, "PHCanAccess",
                new Dictionary<string, object>
                {
                    { "mitre", mitre },
                    { "severity", "MEDIUM" }
                });
            graph.AddFinding(source, "MEDIUM",
                $"{source} found: {path}",
                "Review the item for credential-bearing documents or hidden configuration.");
            count++;
        }

        private static bool CanReadFile(string path)
        {
            try
            {
                using (var stream = new FileStream(path, FileMode.Open,
                    FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    if (stream.Length <= 0 || stream.Length > 16 * 1024) return stream.Length >= 0;
                    int first = stream.ReadByte();
                    return first >= 0;
                }
            }
            catch
            {
                return false;
            }
        }

        private static IEnumerable<string> BoundedEnumerateFiles(
            GraphBuilder graph, string root, string pattern,
            int maxResults, int maxSeconds, int maxDepth)
        {
            var results = new List<string>();
            if (!Directory.Exists(root)) return results;

            var stopwatch = Stopwatch.StartNew();
            var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var pending = new Stack<Tuple<string, int>>();
            pending.Push(Tuple.Create(root, 0));
            int directoryCount = 0;

            while (pending.Count > 0 && results.Count < maxResults &&
                   directoryCount < MaxWalkDirectories &&
                   stopwatch.Elapsed.TotalSeconds < maxSeconds)
            {
                var item = pending.Pop();
                string directory = item.Item1;
                int depth = item.Item2;
                if (!visited.Add(directory) || depth > maxDepth) continue;

                try
                {
                    if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0)
                    {
                        graph.AddDiagnostic("InterestingFiles", "BoundedWalk",
                            "REPARSE_POINT_SKIPPED", "INFO",
                            "Skipped reparse-point directory.", directory);
                        continue;
                    }
                    directoryCount++;

                    foreach (string file in Directory.EnumerateFiles(directory, pattern))
                    {
                        try
                        {
                            if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0)
                                continue;
                        }
                        catch (Exception ex)
                        {
                            graph.AddDiagnostic("InterestingFiles", "EnumerateFile",
                                Logger.ClassifyException(ex), "WARN",
                                Logger.SafeExceptionMessage(ex), file);
                            continue;
                        }

                        results.Add(file);
                        if (results.Count >= maxResults) break;
                    }

                    if (depth < maxDepth)
                    {
                        foreach (string child in Directory.EnumerateDirectories(directory))
                        {
                            if (pending.Count >= MaxWalkDirectories) break;
                            pending.Push(Tuple.Create(child, depth + 1));
                        }
                    }
                }
                catch (Exception ex)
                {
                    string code = Logger.ClassifyException(ex);
                    graph.AddDiagnostic("InterestingFiles", "BoundedWalk",
                        code, code == "ACCESS_DENIED" ? "WARN" : "ERROR",
                        Logger.SafeExceptionMessage(ex), directory);
                }
            }

            if (stopwatch.Elapsed.TotalSeconds >= maxSeconds ||
                results.Count >= maxResults ||
                directoryCount >= MaxWalkDirectories)
            {
                graph.AddDiagnostic("InterestingFiles", "BoundedWalk",
                    "SCAN_LIMIT_REACHED", "WARN",
                    "Inventory walk stopped at configured time, depth, directory, or result limits.",
                    root);
            }
            stopwatch.Stop();
            return results;
        }

        private static IEnumerable<string> BoundedEnumeratePaths(
            GraphBuilder graph, string root, int maxResults,
            int maxSeconds, int maxDepth)
        {
            var results = new List<string>();
            var stopwatch = Stopwatch.StartNew();
            var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var pending = new Stack<Tuple<string, int>>();
            pending.Push(Tuple.Create(root, 0));
            int directoryCount = 0;

            while (pending.Count > 0 && results.Count < maxResults &&
                   directoryCount < MaxWalkDirectories &&
                   stopwatch.Elapsed.TotalSeconds < maxSeconds)
            {
                var item = pending.Pop();
                string directory = item.Item1;
                int depth = item.Item2;
                if (!visited.Add(directory) || depth > maxDepth) continue;

                try
                {
                    if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0)
                    {
                        graph.AddDiagnostic("InterestingFiles", "HiddenWalk",
                            "REPARSE_POINT_SKIPPED", "INFO",
                            "Skipped reparse-point directory.", directory);
                        continue;
                    }
                    directoryCount++;
                    results.Add(directory);

                    foreach (string file in Directory.EnumerateFiles(directory))
                    {
                        results.Add(file);
                        if (results.Count >= maxResults) break;
                    }
                    if (depth < maxDepth)
                    {
                        foreach (string child in Directory.EnumerateDirectories(directory))
                        {
                            if (pending.Count >= MaxWalkDirectories) break;
                            pending.Push(Tuple.Create(child, depth + 1));
                        }
                    }
                }
                catch (Exception ex)
                {
                    string code = Logger.ClassifyException(ex);
                    graph.AddDiagnostic("InterestingFiles", "HiddenWalk",
                        code, code == "ACCESS_DENIED" ? "WARN" : "ERROR",
                        Logger.SafeExceptionMessage(ex), directory);
                }
            }

            if (results.Count >= maxResults ||
                stopwatch.Elapsed.TotalSeconds >= maxSeconds ||
                directoryCount >= MaxWalkDirectories)
            {
                graph.AddDiagnostic("InterestingFiles", "HiddenWalk",
                    "SCAN_LIMIT_REACHED", "WARN",
                    "Hidden-item walk stopped at configured limits.", root);
            }
            stopwatch.Stop();
            return results;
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

                if (deletedCount > 100)
                    deletedCount = 100;
                for (int i = 0; i < deletedCount && count < 100; i++)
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
                    catch (Exception ex)
                    {
                        graph.AddDiagnostic(Name, "InspectRecycleBinItem",
                            Logger.ClassifyException(ex), "WARN",
                            Logger.SafeExceptionMessage(ex),
                            "$Recycle.Bin");
                    }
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
