using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors.InterestingFiles
{
    public class UnattendedCollector : ICollector
    {
        public string Name => "UnattendedInstall";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Checking for unattended install files with credentials...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemNodeId = graph.NewId("target", "SYSTEM");

            var files = GetUnattendedInstallFiles();

            foreach (string file in files)
            {
                var passwords = ExtractUnattendedPwd(file);

                string nid = graph.NewId("unattend", file);
                graph.AddNode(nid, new[] { "PHUnattendedFile" }, new Dictionary<string, object>
                {
                    { "name", $"UNATTEND:{Path.GetFileName(file)}@{graph.Hostname}" },
                    { "file_path", file },
                    { "has_passwords", passwords.Count > 0 },
                    { "password_count", passwords.Count },
                    { "hostname", graph.Hostname }
                });

                string severity = passwords.Count > 0 ? "CRITICAL" : "MEDIUM";

                graph.AddEdge(currentUserId, nid, "PHCanReadUnattended", new Dictionary<string, object>
                {
                    { "file_path", file },
                    { "mitre", "T1552.001" },
                    { "severity", severity }
                });

                if (passwords.Count > 0)
                {
                    graph.AddEdge(nid, systemNodeId, "PHContainsCredentials", new Dictionary<string, object>
                    {
                        { "credential_type", "unattended_install" }
                    });

                    foreach (string pwd in passwords)
                    {
                        graph.AddExtractedCredential(new Dictionary<string, string>
                        {
                            { "source", "Unattended" },
                            { "file", file },
                            { "password_xml", pwd }
                        });
                    }

                    graph.AddFinding("UnattendPwd", "CRITICAL",
                        $"Unattended install file with password(s): {file} ({passwords.Count} credential entr(y/ies))",
                        "Extract credentials from <Password> elements (XML) or AdminPassword/Password keys (INI/.inf)");
                }
                else
                {
                    graph.AddFinding("UnattendFile", "MEDIUM",
                        $"Unattended install file accessible: {file}",
                        "Review for configuration details or residual credentials");
                }

                count++;
            }

            Logger.Status($"Found {count} unattended install file(s)", count > 0 ? "finding" : "info");
        }

        private List<string> ExtractUnattendedPwd(string path)
        {
            var results = new List<string>();
            try
            {
                string ext = Path.GetExtension(path).ToLowerInvariant();

                if (ext == ".inf" || ext == ".ini")
                {
                    // INI-style key=value credential lines (sysprep.inf and similar)
                    foreach (string rawLine in File.ReadAllLines(path))
                    {
                        string line = rawLine.Trim();
                        if (line.Length == 0 || line.StartsWith(";") || line.StartsWith("#") || line.StartsWith("["))
                            continue;

                        int eq = line.IndexOf('=');
                        if (eq <= 0) continue;

                        string key = line.Substring(0, eq).Trim();
                        string value = line.Substring(eq + 1).Trim();
                        if (value.Length == 0) continue;

                        if (key.Equals("AdminPassword", StringComparison.OrdinalIgnoreCase)
                            || key.Equals("Password", StringComparison.OrdinalIgnoreCase)
                            || key.Equals("DomainAdminPassword", StringComparison.OrdinalIgnoreCase)
                            || key.Equals("DomainAdmin", StringComparison.OrdinalIgnoreCase)
                            || key.Equals("ProductKey", StringComparison.OrdinalIgnoreCase))
                        {
                            results.Add($"{key}={value}");
                        }
                    }
                }
                else
                {
                    // XML-style <Password>...</Password> elements
                    string text = File.ReadAllText(path);
                    text = text.Replace("\n", "").Replace("\r", "");
                    foreach (Match match in Regex.Matches(text, @"<Password>.*?</Password>"))
                        results.Add(match.Value);
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Error reading unattended file {path}: {ex.Message}", "warn");
            }
            return results;
        }

        private List<string> GetUnattendedInstallFiles()
        {
            var results = new List<string>();
            try
            {
                var winDir = Environment.GetEnvironmentVariable("windir");
                if (string.IsNullOrEmpty(winDir)) return results;

                var systemDrive = Environment.GetEnvironmentVariable("SystemDrive");
                if (string.IsNullOrEmpty(systemDrive)) systemDrive = "C:";

                string[] searchLocations =
                {
                    $"{winDir}\\sysprep\\sysprep.xml",
                    $"{winDir}\\sysprep\\sysprep.inf",
                    $"{winDir}\\sysprep.inf",
                    $"{winDir}\\Panther\\Unattended.xml",
                    $"{winDir}\\Panther\\Unattend.xml",
                    $"{winDir}\\Panther\\Unattend\\Unattend.xml",
                    $"{winDir}\\Panther\\Unattend\\Unattended.xml",
                    $"{winDir}\\Panther\\unattend\\autounattend.xml",
                    $"{winDir}\\System32\\Sysprep\\unattend.xml",
                    $"{winDir}\\System32\\Sysprep\\Panther\\unattend.xml",
                    $"{winDir}\\System32\\Sysprep\\Unattend\\unattend.xml",
                    $"{winDir}\\..\\unattend.xml",
                    $"{winDir}\\..\\unattend.inf",
                    $"{systemDrive}\\autounattend.xml",
                    "C:\\autounattend.xml",
                };

                foreach (string loc in searchLocations)
                {
                    if (File.Exists(loc))
                        results.Add(loc);
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Error searching for unattended files: {ex.Message}", "warn");
            }
            return results;
        }
    }
}
