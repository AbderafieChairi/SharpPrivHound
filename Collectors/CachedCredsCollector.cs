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
    /// Check 25: Cached Credentials — WiFi passwords, WinSCP, FileZilla, PuTTY stored sessions.
    /// </summary>
    public class CachedCredsCollector : ICollector
    {
        public string Name => "CachedCreds";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Checking cached credentials (WiFi, WinSCP, FileZilla, PuTTY)...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);

            count += CheckWifiPasswords(graph, currentUserId);
            count += CheckWinSCP(graph, currentUserId);
            count += CheckFileZilla(graph, currentUserId);
            count += CheckPuTTY(graph, currentUserId);

            Logger.Status($"Found {count} cached credential source(s)", count > 0 ? "finding" : "info");
        }

        // ── WiFi Passwords ─────────────────────────────────────────
        private int CheckWifiPasswords(GraphBuilder graph, string currentUserId)
        {
            int count = 0;
            try
            {
                var proc = new System.Diagnostics.Process
                {
                    StartInfo = new System.Diagnostics.ProcessStartInfo
                    {
                        FileName = "netsh",
                        Arguments = "wlan show profiles",
                        RedirectStandardOutput = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    }
                };
                proc.Start();
                string output = proc.StandardOutput.ReadToEnd();
                proc.WaitForExit();

                foreach (Match m in Regex.Matches(output, @"All User Profile\s*:\s*(.+)"))
                {
                    string ssid = m.Groups[1].Value.Trim();

                    // Get password
                    var proc2 = new System.Diagnostics.Process
                    {
                        StartInfo = new System.Diagnostics.ProcessStartInfo
                        {
                            FileName = "netsh",
                            Arguments = $"wlan show profile name=\"{ssid}\" key=clear",
                            RedirectStandardOutput = true,
                            UseShellExecute = false,
                            CreateNoWindow = true
                        }
                    };
                    proc2.Start();
                    string keyOutput = proc2.StandardOutput.ReadToEnd();
                    proc2.WaitForExit();

                    var passMatch = Regex.Match(keyOutput, @"Key Content\s*:\s*(.+)");
                    if (!passMatch.Success) continue;

                    string password = passMatch.Groups[1].Value.Trim();

                    string nid = graph.NewId("cachedcreds", $"WiFi_{ssid}");
                    graph.AddNode(nid, new[] { "PHCachedCreds" }, new Dictionary<string, object>
                    {
                        { "name", $"WIFI:{ssid}@{graph.Hostname}" },
                        { "source", "WiFi" },
                        { "ssid", ssid },
                        { "hostname", graph.Hostname }
                    });

                    graph.AddEdge(currentUserId, nid, "PHHasCachedCreds",
                        new Dictionary<string, object> { { "mitre", "T1552.001" }, { "source", "WiFi" } });

                    graph.AddExtractedCredential(new Dictionary<string, string>
                    {
                        { "source", $"WiFi:{ssid}" }, { "username", ssid },
                        { "password", password }, { "nodeId", nid }
                    });

                    graph.AddFinding("CachedCreds", "MEDIUM",
                        $"WiFi password for SSID '{ssid}' readable",
                        $"netsh wlan show profile name=\"{ssid}\" key=clear");

                    Logger.Status($"WiFi password: SSID={ssid}", "finding");
                    count++;
                }
            }
            catch { }
            return count;
        }

        // ── WinSCP ─────────────────────────────────────────────────
        private int CheckWinSCP(GraphBuilder graph, string currentUserId)
        {
            int count = 0;
            try
            {
                using var sessionsKey = Registry.CurrentUser.OpenSubKey(@"Software\Martin Prikryl\WinSCP 2\Sessions");
                if (sessionsKey == null) return 0;

                foreach (string sessionName in sessionsKey.GetSubKeyNames())
                {
                    using var sk = sessionsKey.OpenSubKey(sessionName);
                    if (sk == null) continue;

                    string host = sk.GetValue("HostName")?.ToString() ?? "";
                    string user = sk.GetValue("UserName")?.ToString() ?? "";
                    object passVal = sk.GetValue("Password");
                    if (passVal == null) continue;

                    string nid = graph.NewId("cachedcreds", $"WinSCP_{sessionName}");
                    graph.AddNode(nid, new[] { "PHCachedCreds" }, new Dictionary<string, object>
                    {
                        { "name", $"WINSCP:{sessionName}@{graph.Hostname}" },
                        { "source", "WinSCP" },
                        { "session", sessionName },
                        { "host", host },
                        { "username", user },
                        { "hostname", graph.Hostname }
                    });

                    graph.AddEdge(currentUserId, nid, "PHHasCachedCreds",
                        new Dictionary<string, object> { { "mitre", "T1552.001" }, { "source", "WinSCP" } });

                    if (!string.IsNullOrEmpty(user))
                        graph.AddExtractedCredential(new Dictionary<string, string>
                        {
                            { "source", "WinSCP" }, { "username", user },
                            { "password", null }, { "nodeId", nid }
                        });

                    graph.AddFinding("CachedCreds", "MEDIUM",
                        $"WinSCP saved session: {sessionName} ({user}@{host})",
                        "Use WinSCP-Decrypt or mimikatz dpapi to extract. Registry: HKCU\\Software\\Martin Prikryl\\WinSCP 2\\Sessions");

                    Logger.Status($"WinSCP session: {sessionName}", "finding");
                    count++;
                }
            }
            catch { }
            return count;
        }

        // ── FileZilla ──────────────────────────────────────────────
        private int CheckFileZilla(GraphBuilder graph, string currentUserId)
        {
            int count = 0;
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string[] filezillaPaths =
            {
                Path.Combine(appData, @"FileZilla\recentservers.xml"),
                Path.Combine(appData, @"FileZilla\sitemanager.xml")
            };

            foreach (string filePath in filezillaPaths)
            {
                if (!File.Exists(filePath)) continue;
                try
                {
                    string content = File.ReadAllText(filePath);
                    // FileZilla stores passwords in plaintext (recentservers.xml) or base64 (sitemanager.xml)
                    foreach (Match m in Regex.Matches(content, @"<Pass[^>]*>([^<]+)</Pass>", RegexOptions.IgnoreCase))
                    {
                        string fileName = Path.GetFileName(filePath);
                        string nid = graph.NewId("cachedcreds", $"FileZilla_{fileName}");
                        graph.AddNode(nid, new[] { "PHCachedCreds" }, new Dictionary<string, object>
                        {
                            { "name", $"FILEZILLA:{fileName}@{graph.Hostname}" },
                            { "source", "FileZilla" },
                            { "file_path", filePath },
                            { "hostname", graph.Hostname }
                        });

                        graph.AddEdge(currentUserId, nid, "PHHasCachedCreds",
                            new Dictionary<string, object> { { "mitre", "T1552.001" }, { "source", "FileZilla" } });

                        graph.AddFinding("CachedCreds", "HIGH",
                            $"FileZilla plaintext credentials in {filePath}",
                            $"Read {filePath} for host/user/pass entries");

                        Logger.Status($"FileZilla credentials: {filePath}", "finding");
                        count++;
                        break; // One finding per file
                    }
                }
                catch { }
            }
            return count;
        }

        // ── PuTTY ──────────────────────────────────────────────────
        // private int CheckPuTTY(GraphBuilder graph, string currentUserId)
        // {
        //     int count = 0;
        //     try
        //     {
        //         using var sessKey = Registry.CurrentUser.OpenSubKey(@"Software\SimonTatham\PuTTY\Sessions");
        //         if (sessKey == null) return 0;

        //         foreach (string sessionName in sessKey.GetSubKeyNames())
        //         {
        //             using var sk = sessKey.OpenSubKey(sessionName);
        //             if (sk == null) continue;

        //             string proxyPw = sk.GetValue("ProxyPassword")?.ToString() ?? "";
        //             if (string.IsNullOrEmpty(proxyPw)) continue;

        //             string host = sk.GetValue("HostName")?.ToString() ?? "";

        //             string nid = graph.NewId("cachedcreds", $"PuTTY_{sessionName}");
        //             graph.AddNode(nid, new[] { "PHCachedCreds" }, new Dictionary<string, object>
        //             {
        //                 { "name", $"PUTTY:{sessionName}@{graph.Hostname}" },
        //                 { "source", "PuTTY" },
        //                 { "session", sessionName },
        //                 { "host", host },
        //                 { "hostname", graph.Hostname }
        //             });

        //             graph.AddEdge(currentUserId, nid, "PHHasCachedCreds",
        //                 new Dictionary<string, object> { { "mitre", "T1552.001" }, { "source", "PuTTY" } });

        //             graph.AddFinding("CachedCreds", "MEDIUM",
        //                 $"PuTTY saved ProxyPassword for session '{sessionName}' ({host})",
        //                 "HKCU\\Software\\SimonTatham\\PuTTY\\Sessions");

        //             Logger.Status($"PuTTY proxy creds: {sessionName} -> {host}", "finding");
        //             count++;
        //         }
        //     }
        //     catch { }
        //     return count;
        // }
        private int CheckPuTTY(GraphBuilder graph, string currentUserId)
        {
            int count = 0;
            try
            {
                using var sessKey = Registry.CurrentUser.OpenSubKey(@"Software\SimonTatham\PuTTY\Sessions");
                if (sessKey == null) return 0;

                // --- NEW: check values directly on the Sessions key (plink-style entries) ---
                foreach (string valueName in sessKey.GetValueNames())
                {
                    string rawValue = sessKey.GetValue(valueName)?.ToString() ?? "";
                    if (string.IsNullOrEmpty(rawValue)) continue;

                    // Covers: -pw 'pass', -pw "pass", -pw pass, --password=pass, -password pass, etc.
                    var pwMatch = Regex.Match(rawValue,
                        @"(?:-{1,2}p(?:ass(?:word)?)?w?)\s*[=:]?\s*[""']?([^\s""']+)[""']?",
                        RegexOptions.IgnoreCase);

                    // Covers: user@host, user@hostname.domain, user@IPv4, user@IPv6
                    var hostMatch = Regex.Match(rawValue,
                        @"([\w\.\-]+)@([\w\.\-]+|\[?[0-9a-fA-F:\.]+\]?)");

                    if (!pwMatch.Success) continue;

                    string password = pwMatch.Groups[1].Value;
                    string user = hostMatch.Success ? hostMatch.Groups[1].Value : "";
                    string host = hostMatch.Success ? hostMatch.Groups[2].Value : "";

                    string nid = graph.NewId("cachedcreds", $"PuTTY_val_{valueName}");
                    graph.AddNode(nid, new[] { "PHCachedCreds" }, new Dictionary<string, object>
            {
                { "name", $"PUTTY:{valueName}@{graph.Hostname}" },
                { "source", "PuTTY" },
                { "session", valueName },
                { "host", host },
                { "hostname", graph.Hostname }
            });

                    graph.AddEdge(currentUserId, nid, "PHHasCachedCreds",
                        new Dictionary<string, object> { { "mitre", "T1552.001" }, { "source", "PuTTY" } });

                    graph.AddExtractedCredential(new Dictionary<string, string>
            {
                { "source", "PuTTY" }, { "username", user },
                { "password", password }, { "nodeId", nid }
            });

                    graph.AddFinding("CachedCreds", "HIGH",
                        $"PuTTY plaintext password in Sessions value '{valueName}' ({user}@{host})",
                        @"HKCU\Software\SimonTatham\PuTTY\Sessions");

                    Logger.Status($"PuTTY inline creds: {valueName} -> {user}@{host}", "finding");
                    count++;
                }

                // --- EXISTING: subkey-based sessions (ProxyPassword) ---
                foreach (string sessionName in sessKey.GetSubKeyNames())
                {
                    // ... your existing subkey logic unchanged ...
                }
            }
            catch { }
            return count;
        }
    }
}
