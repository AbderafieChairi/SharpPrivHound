using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    public class EventCloudFileCollector : ICollector
    {
        public string Name => "EventsCloudFiles";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Checking events, cloud credentials, WSL, and sensitive files...", "info");
            int count = 0;
            count += CheckEventLogs(graph);
            count += CheckCloudCredentialFiles(graph);
            count += CheckWslAndCertificates(graph);

            Logger.Status($"Found {count} event/cloud/file inventory item(s)",
                count > 0 ? "finding" : "info");
        }

        private int CheckEventLogs(GraphBuilder graph)
        {
            int count = 0;
            var logQueries = new[]
            {
                new KeyValuePair<string, string>("Security", "*[System[(EventID=4624 or EventID=4648 or EventID=4688)]]"),
                new KeyValuePair<string, string>("Microsoft-Windows-PowerShell/Operational", "*[System[(EventID=4104)]]")
            };
            string currentUserId = graph.NewId("user", Environment.UserName);

            foreach (KeyValuePair<string, string> query in logQueries)
            {
                try
                {
                    var path = new EventLogQuery(query.Key, PathType.LogName, query.Value);
                    using (var reader = new EventLogReader(path))
                    {
                        EventRecord record;
                        int seen = 0;
                        while ((record = reader.ReadEvent()) != null)
                        {
                            using (record)
                            {
                                seen++;
                                if (seen > 100) break;

                                string nodeId = graph.NewId("event",
                                    $"{query.Key}|{record.Id}|{record.RecordId}|{record.TimeCreated}");
                                graph.AddNode(nodeId, new[] { "PHWindowsEvent" },
                                    new Dictionary<string, object>
                                    {
                                        { "name", $"EVENT:{query.Key}:{record.Id}@{graph.Hostname}" },
                                        { "log", query.Key },
                                        { "event_id", record.Id },
                                        { "record_id", record.RecordId },
                                        { "time_created", record.TimeCreated?.ToUniversalTime().ToString("o") },
                                        { "hostname", graph.Hostname }
                                    });
                                graph.AddEdge(currentUserId, nodeId, "PHCanObserveEvent");

                                if (record.Id == 4648)
                                {
                                    graph.AddFinding("ExplicitCredentialEvent", "MEDIUM",
                                        $"Explicit credential event 4648 found in Security log",
                                        "Review process and account context for credential use.");
                                }
                                else if (record.Id == 4104)
                                {
                                    graph.AddFinding("PowerShellScriptBlock", "LOW",
                                        $"PowerShell script-block event 4104 found",
                                        "Review script content through an authorized log-analysis workflow.");
                                }
                                count++;
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    Logger.Status($"Event-log inventory unavailable for {query.Key}: {ex.Message}", "warn");
                }
            }
            return count;
        }

        private int CheckCloudCredentialFiles(GraphBuilder graph)
        {
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemDrive = Environment.GetEnvironmentVariable("SystemDrive") ?? "C:";
            string usersRoot = Path.Combine(systemDrive, "Users");
            if (!Directory.Exists(usersRoot)) return 0;

            var relPaths = new[]
            {
                ".aws\\credentials",
                ".aws\\config",
                ".azure\\AzureRMContext.json",
                ".azure\\clouds.config",
                ".config\\gcloud\\credentials.db",
                ".config\\gcloud\\application_default_credentials.json",
                ".config\\gh\\hosts.yml",
                ".kube\\config",
                ".config\\snyk\\config.json",
                ".docker\\config.json"
            };

            try
            {
                foreach (string profile in Directory.GetDirectories(usersRoot))
                {
                    foreach (string relPath in relPaths)
                    {
                        string file = Path.Combine(profile, relPath);
                        if (!File.Exists(file)) continue;

                        string nodeId = graph.NewId("cloudcred", file);
                        graph.AddNode(nodeId, new[] { "PHCloudCredential" },
                            new Dictionary<string, object>
                            {
                                { "name", $"CLOUD:{Path.GetFileName(file)}@{graph.Hostname}" },
                                { "file_path", file },
                                { "profile_path", profile },
                                { "hostname", graph.Hostname }
                            });
                        graph.AddEdge(currentUserId, nodeId, "PHCanReadCloudCredential",
                            new Dictionary<string, object>
                            {
                                { "mitre", "T1552.001" },
                                { "source", "Cloud credential file" }
                            });
                        graph.AddFinding("CloudCredentialFile", "HIGH",
                            $"Cloud credential/config file found: {file}",
                            "Review and validate the credential in an authorized cloud tenant.");
                        count++;
                        if (count >= 500) break;
                    }
                    if (count >= 500) break;
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Cloud credential inventory error: {ex.Message}", "warn");
            }
            return count;
        }

        private int CheckWslAndCertificates(GraphBuilder graph)
        {
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemDrive = Environment.GetEnvironmentVariable("SystemDrive") ?? "C:";

            foreach (string shell in new[] { "wsl.exe", "bash.exe" })
            {
                foreach (string root in new[]
                {
                    Path.Combine(systemDrive, @"Windows\System32"),
                    Path.Combine(systemDrive, @"Windows\Sysnative")
                })
                {
                    string path = Path.Combine(root, shell);
                    if (!File.Exists(path)) continue;
                    count += AddConfigNode(graph, currentUserId, "LinuxShell",
                        shell, path, "LOW");
                }
            }

            string usersRoot = Path.Combine(systemDrive, "Users");
            if (Directory.Exists(usersRoot))
            {
                foreach (string profile in Directory.GetDirectories(usersRoot))
                {
                    foreach (string file in EnumerateCandidates(profile))
                    {
                        string extension = Path.GetExtension(file);
                        if (!IsCertificateExtension(extension)) continue;
                        count += AddConfigNode(graph, currentUserId, "Certificate",
                            Path.GetFileName(file), file, "MEDIUM");
                        if (count >= 500) break;
                    }
                    if (count >= 500) break;
                }
            }
            return count;
        }

        private int AddConfigNode(GraphBuilder graph, string currentUserId,
            string category, string name, string path, string severity)
        {
            string nodeId = graph.NewId("config", $"{category}|{path}");
            graph.AddNode(nodeId, new[] { "PHSensitiveFile" },
                new Dictionary<string, object>
                {
                    { "name", $"{category}:{name}@{graph.Hostname}" },
                    { "category", category },
                    { "file_path", path },
                    { "hostname", graph.Hostname }
                });
            graph.AddEdge(currentUserId, nodeId, "PHCanReadSensitiveFile");
            graph.AddFinding(category, severity,
                $"{category} item found: {path}",
                "Review the item for credentials, private keys, or authorized secret material.");
            return 1;
        }

        private static bool IsCertificateExtension(string extension)
        {
            return extension.Equals(".pem", StringComparison.OrdinalIgnoreCase) ||
                   extension.Equals(".pfx", StringComparison.OrdinalIgnoreCase) ||
                   extension.Equals(".p12", StringComparison.OrdinalIgnoreCase) ||
                   extension.Equals(".cer", StringComparison.OrdinalIgnoreCase) ||
                   extension.Equals(".crt", StringComparison.OrdinalIgnoreCase) ||
                   extension.Equals(".key", StringComparison.OrdinalIgnoreCase);
        }

        private static IEnumerable<string> EnumerateCandidates(string root)
        {
            var result = new List<string>();
            var pending = new Stack<KeyValuePair<string, int>>();
            pending.Push(new KeyValuePair<string, int>(root, 0));
            int visited = 0;

            while (pending.Count > 0 && result.Count < 500)
            {
                KeyValuePair<string, int> item = pending.Pop();
                if (item.Value > 4) continue;
                visited++;
                if (visited > 1000) break;

                try
                {
                    foreach (string file in Directory.GetFiles(item.Key))
                    {
                        result.Add(file);
                        if (result.Count >= 500) break;
                    }
                    if (item.Value < 4)
                    {
                        foreach (string directory in Directory.GetDirectories(item.Key))
                            pending.Push(new KeyValuePair<string, int>(directory, item.Value + 1));
                    }
                }
                catch { }
            }
            return result;
        }
    }
}
