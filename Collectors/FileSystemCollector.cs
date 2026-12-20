using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    /// <summary>
    /// Covers checks 16, 17, 30 from PrivHound.ps1:
    ///  16. Writable Program Files directories
    ///  17. Cross-user accessible profiles with sensitive files
    ///  30. Shadow Copy sensitive file access
    /// </summary>
    public class FileSystemCollector : ICollector
    {
        public string Name => "FileSystem";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        public void Execute(GraphBuilder graph)
        {
            CheckWritableProgramDirs(graph);
            CheckCrossUserProfiles(graph);
            CheckShadowCopyFiles(graph);
        }

        // ── CHECK 16: Writable Program Dirs ────────────────────────
        private void CheckWritableProgramDirs(GraphBuilder graph)
        {
            Logger.Status("Checking writable Program Files directories...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemNodeId = graph.NewId("target", "SYSTEM");

            string[] programDirRoots =
            {
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)
            };

            foreach (string root in programDirRoots)
            {
                if (!Directory.Exists(root)) continue;
                try
                {
                    foreach (string dir in Directory.GetDirectories(root))
                    {
                        if (!AclHelpers.TestWritableAcl(dir)) continue;

                        string nid = graph.NewId("progdir", dir);
                        graph.AddNode(nid, new[] { "PHWritableProgramDir" }, new Dictionary<string, object>
                        {
                            { "name", $"PROGDIR:{Path.GetFileName(dir)}@{graph.Hostname}" },
                            { "directory", dir },
                            { "hostname", graph.Hostname }
                        });

                        graph.AddEdge(currentUserId, nid, "PHCanWriteProgDir",
                            new Dictionary<string, object> { { "mitre", "T1574.010" } });

                        graph.AddFinding("WritableDir", "MEDIUM",
                            $"Writable Program Files dir: {dir}",
                            "Plant DLL or replace EXE used by a service/task that runs from this directory");

                        Logger.Status($"Writable Program Files dir: {dir}", "finding");
                        count++;
                    }
                }
                catch { }
            }

            Logger.Status($"Found {count} writable Program Files dir(s)", count > 0 ? "finding" : "info");
        }

        // ── CHECK 17: Cross-User Profiles ──────────────────────────
        private void CheckCrossUserProfiles(GraphBuilder graph)
        {
            Logger.Status("Checking cross-user profile access...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string currentUserName = Environment.UserName;

            string usersDir = Path.Combine(Environment.GetEnvironmentVariable("SystemDrive") ?? "C:", "Users");
            if (!Directory.Exists(usersDir)) return;

            string[] sensitiveFileNames =
            {
                "ConsoleHost_history.txt",
                ".git-credentials",
                "*.kdbx",
                "*.rdg",
                "*.key",
                "id_rsa",
                "id_ed25519"
            };

            foreach (string profileDir in Directory.GetDirectories(usersDir))
            {
                string profileUser = Path.GetFileName(profileDir);
                if (profileUser.Equals(currentUserName, StringComparison.OrdinalIgnoreCase)) continue;
                if (profileUser.Equals("Public", StringComparison.OrdinalIgnoreCase)) continue;
                if (profileUser.Equals("Default", StringComparison.OrdinalIgnoreCase)) continue;

                // Test if we can list this profile directory
                bool accessible = false;
                try { Directory.GetFiles(profileDir); accessible = true; }
                catch { }

                if (!accessible) continue;

                string profileNodeId = graph.NewId("profile", profileUser);
                graph.AddNode(profileNodeId, new[] { "PHUserProfile" }, new Dictionary<string, object>
                {
                    { "name", $"PROFILE:{profileUser}@{graph.Hostname}" },
                    { "profile_user", profileUser },
                    { "profile_path", profileDir },
                    { "hostname", graph.Hostname }
                });

                graph.AddEdge(currentUserId, profileNodeId, "PHCanAccessProfile");

                // Search for sensitive files in the profile
                foreach (string pattern in sensitiveFileNames)
                {
                    try
                    {
                        string searchSubDir = pattern.Equals("ConsoleHost_history.txt", StringComparison.OrdinalIgnoreCase)
                            ? Path.Combine(profileDir, @"AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine")
                            : profileDir;

                        if (!Directory.Exists(searchSubDir)) continue;

                        string[] found = pattern.Contains("*")
                            ? Directory.GetFiles(searchSubDir, pattern, SearchOption.AllDirectories)
                            : Directory.GetFiles(searchSubDir, pattern, SearchOption.AllDirectories);

                        foreach (string f in found)
                        {
                            string fileNodeId = graph.NewId("sensfile", f);
                            graph.AddNode(fileNodeId, new[] { "PHSensitiveFile" }, new Dictionary<string, object>
                            {
                                { "name", $"FILE:{Path.GetFileName(f)}@{graph.Hostname}" },
                                { "file_path", f },
                                { "profile_user", profileUser },
                                { "hostname", graph.Hostname }
                            });

                            graph.AddEdge(profileNodeId, fileNodeId, "PHProfileContains");
                            graph.AddFinding("CrossUserProfile", "MEDIUM",
                                $"Cross-user sensitive file: {f} (owner: {profileUser})",
                                $"Read {f} for credentials/secrets");
                            Logger.Status($"Cross-user profile file: {f}", "finding");

                            // Mine git-credentials from other user profiles
                            if (f.EndsWith(".git-credentials", StringComparison.OrdinalIgnoreCase))
                            {
                                try
                                {
                                    foreach (string line in File.ReadAllLines(f))
                                    {
                                        var m = Regex.Match(line, @"https?://([^:]+):([^@]+)@");
                                        if (m.Success)
                                        {
                                            graph.AddExtractedCredential(new Dictionary<string, string>
                                            {
                                                { "source", "CrossUserGitCreds" },
                                                { "username", m.Groups[1].Value },
                                                { "password", m.Groups[2].Value },
                                                { "nodeId", fileNodeId }
                                            });
                                            graph.AddEdge(fileNodeId, fileNodeId, "PHContainsCreds",
                                                new Dictionary<string, object> { { "source", "CrossUserGitCreds" } });
                                        }
                                    }
                                }
                                catch { }
                            }
                        }
                    }
                    catch { }
                }

                graph.AddFinding("CrossUserProfile", "MEDIUM",
                    $"Can access profile: {profileUser} ({profileDir})",
                    $"Enumerate {profileDir} for credentials and secrets");
                count++;
            }

            Logger.Status($"Found {count} accessible cross-user profile(s)", count > 0 ? "finding" : "info");
        }

        // ── CHECK 30: Shadow Copy Sensitive Files ──────────────────
        private void CheckShadowCopyFiles(GraphBuilder graph)
        {
            Logger.Status("Checking shadow copy sensitive files...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string adminNodeId = graph.NewId("target", "LocalAdmin");

            try
            {
                var proc = new System.Diagnostics.Process
                {
                    StartInfo = new System.Diagnostics.ProcessStartInfo
                    {
                        FileName = "vssadmin",
                        Arguments = "list shadows",
                        RedirectStandardOutput = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    }
                };
                proc.Start();
                string output = proc.StandardOutput.ReadToEnd();
                proc.WaitForExit();

                if (string.IsNullOrEmpty(output)) return;

                var shadowPaths = new List<string>();
                foreach (Match m in Regex.Matches(output, @"Shadow Copy Volume:\s*(\\\\[^\s]+)"))
                    shadowPaths.Add(m.Groups[1].Value);

                if (shadowPaths.Count == 0) return;

                string[] sensitiveRelPaths =
                {
                    @"Windows\System32\config\SAM",
                    @"Windows\System32\config\SYSTEM",
                    @"Windows\System32\config\SECURITY",
                    @"Windows\Panther\unattend.xml",
                    @"Windows\System32\config\RegBack\SAM",
                    @"Windows\System32\config\RegBack\SYSTEM"
                };

                foreach (string shadowPath in shadowPaths)
                {
                    string scNodeId = null;
                    string samFileId = null;
                    string sysFileId = null;

                    foreach (string relPath in sensitiveRelPaths)
                    {
                        string fullPath = Path.Combine(shadowPath, relPath);
                        if (!File.Exists(fullPath)) continue;

                        // Create shadow copy node on first accessible file
                        if (scNodeId == null)
                        {
                            scNodeId = graph.NewId("shadowcopy", shadowPath);
                            graph.AddNode(scNodeId, new[] { "PHShadowCopy" }, new Dictionary<string, object>
                            {
                                { "name", $"SHADOW:{shadowPath}@{graph.Hostname}" },
                                { "shadow_path", shadowPath },
                                { "hostname", graph.Hostname }
                            });
                            graph.AddEdge(currentUserId, scNodeId, "PHCanAccessShadowCopy",
                                new Dictionary<string, object> { { "shadow_path", shadowPath }, { "mitre", "T1003.002" } });
                        }

                        string fileNodeId = graph.NewId("sensfile", $"{shadowPath}\\{relPath}");
                        graph.AddNode(fileNodeId, new[] { "PHSensitiveFile" }, new Dictionary<string, object>
                        {
                            { "name", $"SENSFILE:{relPath}@{graph.Hostname}" },
                            { "file_path", $"{shadowPath}\\{relPath}" },
                            { "shadow_path", shadowPath },
                            { "relative_path", relPath },
                            { "hostname", graph.Hostname }
                        });

                        graph.AddEdge(scNodeId, fileNodeId, "PHContainsSensitiveFile",
                            new Dictionary<string, object> { { "file_path", $"{shadowPath}\\{relPath}" } });

                        if (relPath.EndsWith(@"\SAM")) samFileId = fileNodeId;
                        if (relPath == @"Windows\System32\config\SYSTEM") sysFileId = fileNodeId;

                        count++;
                        Logger.Status($"Shadow copy sensitive file: {shadowPath}\\{relPath}", "finding");
                    }

                    if (samFileId != null && sysFileId != null)
                    {
                        graph.AddEdge(samFileId, adminNodeId, "PHCanExtractHashes",
                            new Dictionary<string, object>
                            {
                                { "sam_path", $"{shadowPath}\\Windows\\System32\\config\\SAM" },
                                { "system_path", $"{shadowPath}\\Windows\\System32\\config\\SYSTEM" },
                                { "mitre", "T1003.002" }
                            });
                    }

                    if (scNodeId != null)
                        graph.AddFinding("ShadowCopy", "HIGH",
                            $"Shadow copy '{shadowPath}' contains accessible sensitive files",
                            "Copy SAM/SYSTEM from shadow path, extract hashes with secretsdump");
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Error checking shadow copies: {ex.Message}", "warn");
            }

            Logger.Status($"Found {count} accessible shadow copy file(s)", count > 0 ? "finding" : "info");
        }
    }
}
