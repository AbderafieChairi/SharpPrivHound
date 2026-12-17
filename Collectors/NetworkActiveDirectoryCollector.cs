using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.DirectoryServices;
using System.IO;
using System.Net.NetworkInformation;
using System.Text.RegularExpressions;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    public class NetworkActiveDirectoryCollector : ICollector
    {
        public string Name => "NetworkAndAD";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Checking UDP ports, firewall rules, shares, and AD inventory...", "info");
            int count = 0;
            count += CheckUdpListeners(graph);
            count += CheckFirewallRules(graph);
            count += CheckNetworkShares(graph);
            count += CheckHostsFile(graph);
            count += CheckActiveDirectory(graph);

            Logger.Status($"Found {count} network/AD inventory item(s)",
                count > 0 ? "finding" : "info");
        }

        private int CheckUdpListeners(GraphBuilder graph)
        {
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            foreach (string line in RunCommand("netstat", "-ano -p udp"))
            {
                Match match = Regex.Match(line,
                    @"UDP\s+(\S+):(\d+)\s+(\*:\*)?\s*(\d+)?",
                    RegexOptions.IgnoreCase);
                if (!match.Success) continue;

                string address = match.Groups[1].Value;
                string port = match.Groups[2].Value;
                string pid = match.Groups[4].Success ? match.Groups[4].Value : "0";
                string nodeId = graph.NewId("udp", $"{address}|{port}|{pid}");
                graph.AddNode(nodeId, new[] { "PHNetworkListener" },
                    new Dictionary<string, object>
                    {
                        { "name", $"UDP:{address}:{port}@{graph.Hostname}" },
                        { "protocol", "UDP" },
                        { "address", address },
                        { "port", port },
                        { "pid", pid },
                        { "hostname", graph.Hostname }
                    });
                graph.AddEdge(currentUserId, nodeId, "PHCanObserveListener");
                count++;
            }
            return count;
        }

        private int CheckFirewallRules(GraphBuilder graph)
        {
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string ruleName = null;
            bool enabled = false;
            foreach (string line in RunCommand("netsh",
                "advfirewall firewall show rule name=all verbose"))
            {
                Match name = Regex.Match(line, @"^Rule Name:\s*(.+)", RegexOptions.IgnoreCase);
                if (name.Success)
                {
                    if (ruleName != null)
                        count += AddFirewallRule(graph, currentUserId, ruleName, enabled);
                    ruleName = name.Groups[1].Value.Trim();
                    enabled = false;
                    continue;
                }
                Match enabledMatch = Regex.Match(line, @"^Enabled:\s*(.+)", RegexOptions.IgnoreCase);
                if (enabledMatch.Success)
                    enabled = enabledMatch.Groups[1].Value.Trim().Equals("Yes",
                        StringComparison.OrdinalIgnoreCase);
            }
            if (ruleName != null)
                count += AddFirewallRule(graph, currentUserId, ruleName, enabled);
            return count;
        }

        private int AddFirewallRule(GraphBuilder graph, string currentUserId,
            string ruleName, bool enabled)
        {
            if (!enabled) return 0;
            string nodeId = graph.NewId("firewall", ruleName);
            graph.AddNode(nodeId, new[] { "PHFirewallRule" },
                new Dictionary<string, object>
                {
                    { "name", $"FW:{ruleName}@{graph.Hostname}" },
                    { "rule_name", ruleName },
                    { "enabled", true },
                    { "hostname", graph.Hostname }
                });
            graph.AddEdge(currentUserId, nodeId, "PHCanObserveFirewallRule");
            return 1;
        }

        private int CheckNetworkShares(GraphBuilder graph)
        {
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            foreach (string line in RunCommand("net", "share"))
            {
                Match match = Regex.Match(line,
                    @"^(\S+)\s+(.+?)\s+(?:Disk|IPC)\s*$",
                    RegexOptions.IgnoreCase);
                if (!match.Success) continue;
                string shareName = match.Groups[1].Value.Trim();
                if (shareName.Equals("Name", StringComparison.OrdinalIgnoreCase) ||
                    shareName.Equals("The", StringComparison.OrdinalIgnoreCase))
                    continue;

                string sharePath = match.Groups[2].Value.Trim();
                string nodeId = graph.NewId("share", $"{shareName}|{sharePath}");
                graph.AddNode(nodeId, new[] { "PHNetworkShare" },
                    new Dictionary<string, object>
                    {
                        { "name", $"SHARE:{shareName}@{graph.Hostname}" },
                        { "share_name", shareName },
                        { "share_path", sharePath },
                        { "hostname", graph.Hostname }
                    });
                graph.AddEdge(currentUserId, nodeId, "PHCanObserveShare");
                graph.AddFinding("NetworkShare", "LOW",
                    $"Network share: {shareName} -> {sharePath}",
                    "Review share and NTFS permissions before assuming writable access.");
                count++;
            }
            return count;
        }

        private int CheckHostsFile(GraphBuilder graph)
        {
            int count = 0;
            try
            {
                string systemRoot = Environment.GetEnvironmentVariable("SystemRoot");
                if (string.IsNullOrEmpty(systemRoot)) return 0;
                string hosts = Path.Combine(systemRoot, @"System32\drivers\etc\hosts");
                if (!File.Exists(hosts)) return 0;

                int unusualEntries = 0;
                foreach (string line in File.ReadAllLines(hosts))
                {
                    string trimmed = line.Trim();
                    if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith("#"))
                        continue;
                    unusualEntries++;
                }
                if (unusualEntries == 0) return 0;

                string nodeId = graph.NewId("hosts", hosts);
                string currentUserId = graph.NewId("user", Environment.UserName);
                graph.AddNode(nodeId, new[] { "PHSensitiveFile" },
                    new Dictionary<string, object>
                    {
                        { "name", $"HOSTS:{graph.Hostname}" },
                        { "file_path", hosts },
                        { "entry_count", unusualEntries },
                        { "hostname", graph.Hostname }
                    });
                graph.AddEdge(currentUserId, nodeId, "PHCanReadSensitiveFile");
                count = 1;
            }
            catch (Exception ex)
            {
                Logger.Status($"Hosts-file inventory error: {ex.Message}", "warn");
            }
            return count;
        }

        private int CheckActiveDirectory(GraphBuilder graph)
        {
            int count = 0;
            string domain = IPGlobalProperties.GetIPGlobalProperties().DomainName;
            if (string.IsNullOrEmpty(domain)) return 0;

            string currentUserId = graph.NewId("user", Environment.UserName);
            try
            {
                using (DirectoryEntry rootDse = new DirectoryEntry("LDAP://RootDSE"))
                {
                    string namingContext = rootDse.Properties["defaultNamingContext"].Value?.ToString();
                    if (string.IsNullOrEmpty(namingContext)) return 0;

                    string domainNodeId = graph.NewId("domain", domain);
                    graph.AddNode(domainNodeId, new[] { "PHDomain" },
                        new Dictionary<string, object>
                        {
                            { "name", domain.ToUpperInvariant() },
                            { "domain", domain },
                            { "naming_context", namingContext }
                        });
                    graph.AddEdge(currentUserId, domainNodeId, "PHCanEnumerateAD");

                    using (DirectoryEntry domainEntry =
                        new DirectoryEntry("LDAP://" + namingContext))
                    using (DirectorySearcher searcher =
                        new DirectorySearcher(domainEntry,
                            "(objectClass=*)",
                            new[] { "ms-DS-MachineAccountQuota" }, SearchScope.Base))
                    {
                        SearchResult result = searcher.FindOne();
                        if (result?.Properties.Contains("ms-DS-MachineAccountQuota") == true)
                        {
                            int quota = Convert.ToInt32(
                                result.Properties["ms-DS-MachineAccountQuota"][0]);
                            graph.AddNode(graph.NewId("adpolicy", $"MAQ:{domain}"),
                                new[] { "PHADPolicy" },
                                new Dictionary<string, object>
                                {
                                    { "name", $"AD MAQ:{domain}" },
                                    { "machine_account_quota", quota },
                                    { "domain", domain }
                                });
                            graph.AddFinding("MachineAccountQuota",
                                quota > 0 ? "MEDIUM" : "LOW",
                                $"AD machine-account quota is {quota}",
                                "Review staged-computer and computer-account creation abuse paths.");
                            count++;
                        }
                    }

                    using (DirectoryEntry root = new DirectoryEntry("LDAP://" + namingContext))
                    using (DirectorySearcher searcher = new DirectorySearcher(
                        root,
                        "(objectCategory=pKICertificateTemplate)",
                        new[] { "cn", "displayName", "msPKI-Certificate-Name-Flag",
                            "msPKI-Enrollment-Flag", "pKIExtendedKeyUsage" },
                        SearchScope.Subtree))
                    {
                        searcher.SizeLimit = 100;
                        searcher.PageSize = 100;
                        foreach (SearchResult candidate in searcher.FindAll())
                        {
                            string name = candidate.Properties.Contains("displayName")
                                ? candidate.Properties["displayName"][0]?.ToString()
                                : candidate.Properties["cn"][0]?.ToString();
                            if (string.IsNullOrEmpty(name)) continue;

                            string templateId = graph.NewId("adcs", name);
                            graph.AddNode(templateId, new[] { "PHADCSCandidate" },
                                new Dictionary<string, object>
                                {
                                    { "name", $"ADCS:{name}@{domain}" },
                                    { "template", name },
                                    { "domain", domain },
                                    { "hostname", graph.Hostname }
                                });
                            graph.AddEdge(domainNodeId, templateId, "PHOffersCertificateTemplate");
                            graph.AddFinding("AdcsTemplateCandidate", "LOW",
                                $"AD CS certificate template candidate: {name}",
                                "Review template flags and principal ACLs for ESC-style enrollment rights.");
                            count++;
                            if (count >= 250) break;
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"AD inventory unavailable or denied: {ex.Message}", "warn");
            }
            return count;
        }

        private static IEnumerable<string> RunCommand(string fileName, string arguments)
        {
            var lines = new List<string>();
            try
            {
                var process = new Process
                {
                    StartInfo = new ProcessStartInfo
                    {
                        FileName = fileName,
                        Arguments = arguments,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    }
                };
                process.Start();
                lines.AddRange((process.StandardOutput.ReadToEnd() ?? "").Split(
                    new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries));
                process.WaitForExit(10000);
            }
            catch { }
            return lines;
        }
    }
}
