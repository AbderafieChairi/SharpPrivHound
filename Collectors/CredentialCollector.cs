using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    /// <summary>
    /// Covers checks 9-13 from PrivHound.ps1:
    ///   9.  Stored Credentials (cmdkey + AutoLogon)
    ///  10.  GPP Cached Passwords
    ///  11.  Unattended Install Files
    ///  12.  PowerShell History + credential mining
    ///  13.  Sensitive Files (.git-credentials, SAM backups, etc.)
    /// Also populates graph.ExtractedCreds for the CrossUserPrivilegeCollector.
    /// </summary>
    public class CredentialCollector : ICollector
    {
        public string Name => "StoredCreds";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        public void Execute(GraphBuilder graph)
        {
            CheckStoredCredentials(graph);
            CheckGPPPasswords(graph);
            CheckUnattendFiles(graph);
            CheckPSHistory(graph);
            CheckSensitiveFiles(graph);
        }

        // ── CHECK 9: Stored Credentials ────────────────────────────
        private void CheckStoredCredentials(GraphBuilder graph)
        {
            Logger.Status("Checking stored credentials (cmdkey)...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);

            // cmdkey /list
            try
            {
                var proc = new System.Diagnostics.Process
                {
                    StartInfo = new System.Diagnostics.ProcessStartInfo
                    {
                        FileName = "cmdkey",
                        Arguments = "/list",
                        RedirectStandardOutput = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    }
                };
                proc.Start();
                string output = proc.StandardOutput.ReadToEnd();
                proc.WaitForExit();

                string currentTarget = null;
                string currentType = null;
                string currentUser = null;

                void FlushEntry()
                {
                    if (currentTarget == null) return;
                    string label = Regex.Replace(currentTarget, @"[^a-zA-Z0-9_\-]", "_");
                    string nid = graph.NewId("cred", $"cmdkey_{label}");
                    graph.AddNode(nid, new[] { "PHStoredCredential" }, new Dictionary<string, object>
                    {
                        { "name", $"STOREDCREDS:{currentTarget}@{graph.Hostname}" },
                        { "source", "cmdkey" },
                        { "target", currentTarget },
                        { "cred_type", currentType },
                        { "cred_user", currentUser },
                        { "hostname", graph.Hostname }
                    });
                    graph.AddEdge(currentUserId, nid, "PHHasStoredCreds");
                    graph.AddFinding("Creds", "MEDIUM", $"Stored credential target: {currentTarget} user: {currentUser}", "runas /savecred /user:");
                    count++;

                    if (currentUser != null)
                    {
                        // Add to extracted creds for cross-user pipeline
                        graph.AddExtractedCredential(new Dictionary<string, string>
                        {
                            { "source", "cmdkey" }, { "username", currentUser }, { "password", null }, { "nodeId", nid }
                        });
                    }

                    currentTarget = null; currentType = null; currentUser = null;
                }

                foreach (string line in output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    var m = Regex.Match(line, @"^\s*Target:\s*(.+)");
                    if (m.Success) { FlushEntry(); currentTarget = m.Groups[1].Value.Trim(); continue; }
                    m = Regex.Match(line, @"^\s*Type:\s*(.+)");
                    if (m.Success && currentTarget != null) { currentType = m.Groups[1].Value.Trim(); continue; }
                    m = Regex.Match(line, @"^\s*User:\s*(.+)");
                    if (m.Success && currentTarget != null) { currentUser = m.Groups[1].Value.Trim(); }
                }
                FlushEntry();
            }
            catch (Exception ex)
            {
                Logger.Status($"Error in cmdkey check: {ex.Message}", "warn");
            }

            // AutoLogon credentials via registry
            try
            {
                string autoPassword = Registry.GetValue(
                    @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                    "DefaultPassword", null)?.ToString();

                if (!string.IsNullOrEmpty(autoPassword))
                {
                    string autoUser = Registry.GetValue(
                        @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                        "DefaultUserName", "")?.ToString();
                    string autoDomain = Registry.GetValue(
                        @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                        "DefaultDomainName", "")?.ToString();

                    string nid = graph.NewId("cred", "autologon");
                    graph.AddNode(nid, new[] { "PHStoredCredential" }, new Dictionary<string, object>
                    {
                        { "name", $"AUTOLOGON:{autoUser}@{graph.Hostname}" },
                        { "source", "WinlogonAutoLogon" },
                        { "username", autoUser },
                        { "hostname", graph.Hostname }
                    });
                    graph.AddEdge(currentUserId, nid, "PHCanReadCreds");
                    graph.AddFinding("AutoLogon", "CRITICAL", $"AutoLogon credentials: {autoDomain}\\{autoUser}", "reg query HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon");

                    graph.AddExtractedCredential(new Dictionary<string, string>
                    {
                        { "source", "Winlogon" }, { "username", autoUser },
                        { "password", autoPassword }, { "nodeId", nid }
                    });
                    count++;
                    Logger.Status($"AutoLogon credentials found: {autoDomain}\\{autoUser}", "finding");
                }
            }
            catch { }

            Logger.Status($"Found {count} stored credential(s)", count > 0 ? "finding" : "info");
        }

        // ── CHECK 10: GPP Cached Passwords ─────────────────────────
        private void CheckGPPPasswords(GraphBuilder graph)
        {
            Logger.Status("Checking for GPP cached passwords...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);

            string[] gppFiles = { "Groups.xml", "Services.xml", "Scheduledtasks.xml", "DataSources.xml", "Printers.xml", "Drives.xml" };
            string[] searchBases = {
                Path.Combine(Environment.GetEnvironmentVariable("PROGRAMDATA") ?? @"C:\ProgramData",
                    @"Microsoft\Group Policy\History"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SYSVOL")
            };

            foreach (string basePath in searchBases)
            {
                if (!Directory.Exists(basePath)) continue;
                foreach (string gppFile in gppFiles)
                {
                    try
                    {
                        foreach (string f in Directory.GetFiles(basePath, gppFile, SearchOption.AllDirectories))
                        {
                            string content = File.ReadAllText(f);
                            if (!content.Contains("cpassword=\"")) continue;

                            string nid = graph.NewId("gpp", f);
                            graph.AddNode(nid, new[] { "PHGPPPassword" }, new Dictionary<string, object>
                            {
                                { "name", $"GPP:{Path.GetFileName(f)}@{graph.Hostname}" },
                                { "file_path", f },
                                { "file_name", Path.GetFileName(f) },
                                { "hostname", graph.Hostname }
                            });

                            graph.AddEdge(currentUserId, nid, "PHCanDecryptGPP",
                                new Dictionary<string, object> { { "mitre", "T1552.006" } });
                            graph.AddFinding("GPP", "CRITICAL", $"GPP password in {f}", "Get-GPPPassword / gpp-decrypt / python gpp_decrypt.py");

                            // Extract and decrypt cpasswords
                            foreach (Match m in Regex.Matches(content, @"cpassword=""([^""]+)"""))
                            {
                                string cpassword = m.Groups[1].Value;
                                string decrypted = CryptoHelpers.DecryptGPPPassword(cpassword);
                                if (!string.IsNullOrEmpty(decrypted))
                                {
                                    string usr = Regex.Match(content, @"userName=""([^""]+)""").Groups[1].Value;
                                    graph.AddExtractedCredential(new Dictionary<string, string>
                                    {
                                        { "source", "GPP" }, { "username", usr },
                                        { "password", decrypted }, { "nodeId", nid }
                                    });
                                    Logger.Status($"GPP decrypted credential for: {usr}", "finding");
                                }
                            }

                            count++;
                        }
                    }
                    catch { }
                }
            }

            Logger.Status($"Found {count} GPP password file(s)", count > 0 ? "finding" : "info");
        }

        // ── CHECK 11: Unattended Install Files ─────────────────────
        private void CheckUnattendFiles(GraphBuilder graph)
        {
            Logger.Status("Checking for unattended install files...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string adminNodeId = graph.NewId("target", "LocalAdmin");
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string sysRoot = Environment.GetEnvironmentVariable("SystemRoot") ?? winDir;

            string[] candidates =
            {
                @"C:\unattend.xml",
                Path.Combine(sysRoot, @"Panther\unattend.xml"),
                Path.Combine(sysRoot, @"Panther\Unattend\unattend.xml"),
                Path.Combine(sysRoot, @"system32\sysprep\unattend.xml"),
                Path.Combine(sysRoot, @"system32\sysprep\sysprep.xml"),
                Path.Combine(sysRoot, @"system32\sysprep\Panther\unattend.xml")
            };

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string path in candidates)
            {
                if (!File.Exists(path)) continue;
                string key = Path.GetFullPath(path).ToLowerInvariant();
                if (!seen.Add(key)) continue;

                string content;
                try { content = File.ReadAllText(path); }
                catch { continue; }

                if (!Regex.IsMatch(content, @"<Password>|<AutoLogon>|<AdministratorPassword>", RegexOptions.IgnoreCase))
                    continue;

                string nid = graph.NewId("unattend", key);
                graph.AddNode(nid, new[] { "PHUnattendFile" }, new Dictionary<string, object>
                {
                    { "name", $"UNATTEND:{Path.GetFileName(path)}@{graph.Hostname}" },
                    { "file_path", path },
                    { "hostname", graph.Hostname }
                });
                graph.AddEdge(currentUserId, nid, "PHCanReadCreds",
                    new Dictionary<string, object> { { "mitre", "T1552.001" } });
                graph.AddEdge(nid, adminNodeId, "PHEscalatesTo");
                graph.AddFinding("Unattend", "HIGH", $"Unattend file with credentials: {path}", $"type {path} | findstr /i password");
                Logger.Status($"Unattend credentials found: {path}", "finding");
                count++;
            }

            Logger.Status($"Found {count} unattend file(s) with credentials", count > 0 ? "finding" : "info");
        }

        // ── CHECK 12: PowerShell History ───────────────────────────
        private void CheckPSHistory(GraphBuilder graph)
        {
            Logger.Status("Checking PowerShell history/transcripts...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);

            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string histPath = Path.Combine(appData, @"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt");

            if (File.Exists(histPath))
            {
                string nid = graph.NewId("pshist", "ConsoleHost_history");
                graph.AddNode(nid, new[] { "PHPSHistory" }, new Dictionary<string, object>
                {
                    { "name", $"PSHIST:ConsoleHost_history@{graph.Hostname}" },
                    { "file_path", histPath },
                    { "source", "PSReadLine" },
                    { "hostname", graph.Hostname }
                });
                graph.AddEdge(currentUserId, nid, "PHCanReadHistory",
                    new Dictionary<string, object> { { "mitre", "T1552.001" } });
                graph.AddFinding("PSHistory", "MEDIUM", $"PowerShell history: {histPath}", $"type \"{histPath}\"");
                count++;

                // Mine credentials from history
                try
                {
                    string histContent = File.ReadAllText(histPath);
                    bool foundCreds = false;

                    var patterns = new[]
                    {
                        (Pattern: @"ConvertTo-SecureString\s+['""]([^'""]+)['""]\s+-AsPlainText", PassGroup: 1, UserGroup: 0, Label: "SecureString"),
                        (Pattern: @"-Password\s+['""]([^'""]+)['""]", PassGroup: 1, UserGroup: 0, Label: "Password param"),
                        (Pattern: @"net\s+use\s+.*?/user:(\S+)\s+(\S+)", PassGroup: 2, UserGroup: 1, Label: "net use"),
                    };

                    foreach (var (Pattern, PassGroup, UserGroup, Label) in patterns)
                    {
                        foreach (Match m in Regex.Matches(histContent, Pattern, RegexOptions.IgnoreCase))
                        {
                            string pw = m.Groups[PassGroup].Value;
                            string un = UserGroup > 0 ? m.Groups[UserGroup].Value : null;
                            if (!string.IsNullOrEmpty(pw))
                            {
                                graph.AddExtractedCredential(new Dictionary<string, string>
                                {
                                    { "source", "PSHistory" }, { "username", un },
                                    { "password", pw }, { "nodeId", nid }
                                });
                                foundCreds = true;
                            }
                        }
                    }

                    if (foundCreds)
                    {
                        graph.AddEdge(nid, nid, "PHContainsCreds", new Dictionary<string, object> { { "source", "PSHistory" } });
                        graph.AddFinding("PSHistory", "HIGH", "Credentials found in PS history", $"Review {histPath} for passwords");
                        Logger.Status("Credentials found in PS history", "finding");
                    }
                }
                catch { }
            }

            // Transcript logging
            try
            {
                string transcriptDir = Registry.GetValue(
                    @"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription",
                    "OutputDirectory", null)?.ToString();
                int transcriptEnabled = (int?)Registry.GetValue(
                    @"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription",
                    "EnableTranscripting", 0) ?? 0;

                if (transcriptEnabled == 1 && !string.IsNullOrEmpty(transcriptDir) && Directory.Exists(transcriptDir))
                {
                    string nid = graph.NewId("pshist", "Transcripts");
                    graph.AddNode(nid, new[] { "PHPSHistory" }, new Dictionary<string, object>
                    {
                        { "name", $"PSHIST:Transcripts@{graph.Hostname}" },
                        { "file_path", transcriptDir },
                        { "source", "Transcription" },
                        { "hostname", graph.Hostname }
                    });
                    graph.AddEdge(currentUserId, nid, "PHCanReadHistory",
                        new Dictionary<string, object> { { "mitre", "T1552.001" } });
                    graph.AddFinding("PSTranscript", "MEDIUM", $"PS transcript directory: {transcriptDir}", $"dir \"{transcriptDir}\"");
                    count++;
                }
            }
            catch { }

            Logger.Status($"Found {count} PS history/transcript source(s)", count > 0 ? "finding" : "info");
        }

        // ── CHECK 13: Sensitive Files ───────────────────────────────
        private void CheckSensitiveFiles(GraphBuilder graph)
        {
            Logger.Status("Checking for sensitive files...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);

            string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string sysRoot = Environment.GetEnvironmentVariable("SystemRoot") ?? winDir;

            var candidates = new[]
            {
                (Path: Path.Combine(userProfile, ".git-credentials"), Desc: "Git credential store"),
                (Path: Path.Combine(sysRoot, @"repair\SAM"), Desc: "SAM hive backup"),
                (Path: Path.Combine(sysRoot, @"repair\SYSTEM"), Desc: "SYSTEM hive backup"),
                (Path: Path.Combine(sysRoot, @"System32\config\RegBack\SAM"), Desc: "SAM RegBack"),
                (Path: Path.Combine(sysRoot, @"System32\config\RegBack\SYSTEM"), Desc: "SYSTEM RegBack")
            };

            foreach (var (Path, Desc) in candidates)
            {
                if (!File.Exists(Path)) continue;

                string nid = graph.NewId("sensfile", Path);
                graph.AddNode(nid, new[] { "PHSensitiveFile" }, new Dictionary<string, object>
                {
                    { "name", $"FILE:{System.IO.Path.GetFileName(Path)}@{graph.Hostname}" },
                    { "file_path", Path },
                    { "description", Desc },
                    { "hostname", graph.Hostname }
                });
                graph.AddEdge(currentUserId, nid, "PHCanAccessFile",
                    new Dictionary<string, object> { { "mitre", "T1552.001" } });
                graph.AddFinding("SensFile", "MEDIUM", $"{Desc}: {Path}", $"copy \"{Path}\" C:\\temp\\");
                Logger.Status($"Sensitive file: {Path}", "finding");
                count++;

                // Mine git credentials
                if (Path.EndsWith(".git-credentials", StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        foreach (string line in File.ReadAllLines(Path))
                        {
                            var m = Regex.Match(line, @"https?://([^:]+):([^@]+)@");
                            if (m.Success)
                            {
                                string usr = m.Groups[1].Value;
                                string pass = m.Groups[2].Value;
                                graph.AddExtractedCredential(new Dictionary<string, string>
                                {
                                    { "source", "GitCredentials" }, { "username", usr },
                                    { "password", pass }, { "nodeId", nid }
                                });
                                graph.AddEdge(nid, nid, "PHContainsCreds",
                                    new Dictionary<string, object> { { "source", "GitCredentials" } });
                                Logger.Status($"Git credential found for: {usr}", "finding");
                            }
                        }
                    }
                    catch { }
                }
            }

            Logger.Status($"Found {count} sensitive file(s)", count > 0 ? "finding" : "info");
        }
    }
}
