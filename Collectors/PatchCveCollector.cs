using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Management;
using System.Reflection;
using Microsoft.Win32;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    public class PatchCveCollector : ICollector
    {
        public string Name => "PatchCVE";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Checking patch and Windows CVE candidates...", "info");
            int count = CheckWindowsCves(graph);
            Logger.Status($"Found {count} candidate Windows CVE/KB item(s)",
                count > 0 ? "finding" : "info");
        }

        private int CheckWindowsCves(GraphBuilder graph)
        {
            int count = 0;
            try
            {
                string json = ReadEmbeddedResource("windows_version_exploits.json.gz");
                if (string.IsNullOrEmpty(json)) return 0;

                Dictionary<string, object> definitions =
                    SimpleJsonParser.AsObject(SimpleJsonParser.Parse(json));
                List<object> products = SimpleJsonParser.AsArray(
                    SimpleJsonParser.Get(definitions, "p"));
                if (products == null) return 0;

                string caption = GetOsCaption();
                string build = GetRegistryString(
                    @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                    "CurrentBuild", Environment.OSVersion.Version.Build.ToString());
                HashSet<string> hotfixes = GetInstalledHotfixes();

                string currentUserId = graph.NewId("user", Environment.UserName);
                string buildNode = graph.NewId("osbuild", build);
                graph.AddNode(buildNode, new[] { "PHOSBuild" },
                    new Dictionary<string, object>
                    {
                        { "name", $"BUILD:{build}@{graph.Hostname}" },
                        { "os_caption", caption },
                        { "build", build },
                        { "hostname", graph.Hostname }
                    });
                graph.AddEdge(currentUserId, buildNode, "PHCanObserveOSBuild");

                foreach (object productItem in products)
                {
                    List<object> product = SimpleJsonParser.AsArray(productItem);
                    if (product.Count < 2) continue;
                    string productName = SimpleJsonParser.AsString(product[0]);
                    if (!IsCandidateProduct(productName, caption)) continue;
                    List<object> entries = SimpleJsonParser.AsArray(product[1]);
                    if (entries == null) continue;

                    foreach (object entryItem in entries)
                    {
                        List<object> entry = SimpleJsonParser.AsArray(entryItem);
                        if (count >= 500) return count;
                        if (entry.Count < 4) continue;
                        string cve = SimpleJsonParser.AsString(entry[0]);
                        string kb = SimpleJsonParser.AsString(entry[1]);
                        string severity = SimpleJsonParser.AsString(entry[2]);
                        string impact = SimpleJsonParser.AsString(entry[3]);
                        if (string.IsNullOrEmpty(cve) && string.IsNullOrEmpty(kb)) continue;
                        if (!string.IsNullOrEmpty(kb) &&
                            hotfixes.Contains("KB" + kb))
                            continue;

                        string cveNode = graph.NewId("cve",
                            $"{cve}|{kb}|{productName}");
                        graph.AddNode(cveNode, new[] { "PHWindowsCVE" },
                            new Dictionary<string, object>
                            {
                                { "name", $"CVE:{cve ?? kb}@{graph.Hostname}" },
                                { "cve", cve },
                                { "kb", kb == null ? null : "KB" + kb },
                                { "severity", severity },
                                { "impact", impact },
                                { "product", productName },
                                { "installed_kb", false },
                                { "hostname", graph.Hostname }
                            });
                        graph.AddEdge(buildNode, cveNode, "PHHasCandidateCVE",
                            new Dictionary<string, object>
                            {
                                { "product_match", productName },
                                { "confidence", "candidate" }
                            });

                        string findingSeverity = NormalizeSeverity(severity);
                        graph.AddFinding("WindowsCveCandidate", findingSeverity,
                            $"Candidate {cve ?? ("KB" + kb)} for {productName}",
                            $"Verify KB{kb ?? "unknown"} applicability and installed superseding updates.");
                        count++;
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Windows CVE inventory failed: {ex.Message}", "warn");
            }
            return count;
        }

        private static bool IsCandidateProduct(string productName, string caption)
        {
            if (string.IsNullOrEmpty(productName) || string.IsNullOrEmpty(caption))
                return false;

            if (caption.IndexOf("Windows 11", StringComparison.OrdinalIgnoreCase) >= 0)
                return productName.IndexOf("Windows 11", StringComparison.OrdinalIgnoreCase) >= 0;
            if (caption.IndexOf("Windows 10", StringComparison.OrdinalIgnoreCase) >= 0)
                return productName.IndexOf("Windows 10", StringComparison.OrdinalIgnoreCase) >= 0;
            if (caption.IndexOf("Windows Server 2025", StringComparison.OrdinalIgnoreCase) >= 0)
                return productName.IndexOf("Windows Server 2025",
                    StringComparison.OrdinalIgnoreCase) >= 0;
            if (caption.IndexOf("Windows Server 2022", StringComparison.OrdinalIgnoreCase) >= 0)
                return productName.IndexOf("Windows Server 2022",
                    StringComparison.OrdinalIgnoreCase) >= 0;
            if (caption.IndexOf("Windows Server 2019", StringComparison.OrdinalIgnoreCase) >= 0)
                return productName.IndexOf("Windows Server 2019",
                    StringComparison.OrdinalIgnoreCase) >= 0;
            if (caption.IndexOf("Windows Server 2016", StringComparison.OrdinalIgnoreCase) >= 0)
                return productName.IndexOf("Windows Server 2016",
                    StringComparison.OrdinalIgnoreCase) >= 0;
            if (caption.IndexOf("Windows 8.1", StringComparison.OrdinalIgnoreCase) >= 0)
                return productName.IndexOf("Windows 8.1",
                    StringComparison.OrdinalIgnoreCase) >= 0;
            if (caption.IndexOf("Windows 7", StringComparison.OrdinalIgnoreCase) >= 0)
                return productName.IndexOf("Windows 7",
                    StringComparison.OrdinalIgnoreCase) >= 0;

            return productName.IndexOf(caption, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static HashSet<string> GetInstalledHotfixes()
        {
            var hotfixes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using (var searcher = new ManagementObjectSearcher(
                    @"root\cimv2",
                    "SELECT HotFixID FROM Win32_QuickFixEngineering"))
                {
                    foreach (ManagementObject hotfix in searcher.Get())
                    {
                        string id = hotfix["HotFixID"]?.ToString();
                        if (!string.IsNullOrEmpty(id))
                            hotfixes.Add(id.Trim());
                    }
                }
            }
            catch { }
            return hotfixes;
        }

        private static string GetOsCaption()
        {
            try
            {
                using (var searcher = new ManagementObjectSearcher(
                    @"root\cimv2",
                    "SELECT Caption FROM Win32_OperatingSystem"))
                {
                    foreach (ManagementObject os in searcher.Get())
                        return os["Caption"]?.ToString() ?? "Unknown";
                }
            }
            catch { }
            return "Unknown";
        }

        private static string GetRegistryString(string keyPath, string valueName,
            string fallback)
        {
            try
            {
                object value = Registry.GetValue(keyPath, valueName, fallback);
                return value?.ToString() ?? fallback;
            }
            catch
            {
                return fallback;
            }
        }

        private static string ReadEmbeddedResource(string fileName)
        {
            Assembly assembly = Assembly.GetExecutingAssembly();
            foreach (string name in assembly.GetManifestResourceNames())
            {
                if (name.EndsWith("." + fileName, StringComparison.OrdinalIgnoreCase))
                {
                    using (Stream stream = assembly.GetManifestResourceStream(name))
                    {
                        if (fileName.EndsWith(".gz", StringComparison.OrdinalIgnoreCase))
                        {
                            using (var gzip = new GZipStream(stream, CompressionMode.Decompress))
                            using (var reader = new StreamReader(gzip))
                                return reader.ReadToEnd();
                        }
                        using (var reader = new StreamReader(stream))
                            return reader.ReadToEnd();
                    }
                }
            }
            return null;
        }

        private static string NormalizeSeverity(string severity)
        {
            if (severity == null) return "LOW";
            if (severity.IndexOf("Critical", StringComparison.OrdinalIgnoreCase) >= 0)
                return "CRITICAL";
            if (severity.IndexOf("Important", StringComparison.OrdinalIgnoreCase) >= 0 ||
                severity.IndexOf("Moderate", StringComparison.OrdinalIgnoreCase) >= 0)
                return "HIGH";
            return "LOW";
        }
    }
}
