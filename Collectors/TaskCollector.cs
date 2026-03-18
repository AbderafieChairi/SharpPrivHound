using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text.RegularExpressions;
using System.Xml;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    /// <summary>
    /// Covers check 6 from PrivHound.ps1:
    ///   6. Scheduled Tasks — finds writable binaries for SYSTEM-run tasks.
    /// Uses schtasks.exe /query /XML to avoid the TaskScheduler NuGet library
    /// which fails on .NET 9 in certain environments.
    /// </summary>
    public class TaskCollector : ICollector
    {
        public string Name => "ScheduledTasks";

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Checking scheduled tasks...", "info");
            int count = 0;

            try
            {
                // Get all tasks as XML with one call
                string xml = RunSchtasks("/query /XML");
                if (string.IsNullOrEmpty(xml))
                {
                    Logger.Status("Found 0 writable task binary(ies)", "info");
                    return;
                }

                var tasks = ParseTasksFromXml(xml);

                string currentUserId = graph.NewId("user", Environment.UserName);
                string systemNodeId = graph.NewId("target", "SYSTEM");

                foreach (var (taskName, exe, runAs) in tasks)
                {
                    if (!Regex.IsMatch(runAs, @"SYSTEM|LocalSystem|S-1-5-18", RegexOptions.IgnoreCase))
                        continue;
                    if (!File.Exists(exe)) continue;
                    if (!AclHelpers.TestWritableAcl(exe)) continue;

                    string nid = graph.NewId("task", taskName);
                    graph.AddNode(nid, new[] { "PHScheduledTask" }, new Dictionary<string, object>
                    {
                        { "name", $"TASK:{taskName}@{graph.Hostname}" },
                        { "task_name", taskName },
                        { "executable", exe },
                        { "run_as", runAs },
                        { "hostname", graph.Hostname }
                    });

                    graph.AddEdge(currentUserId, nid, "PHCanWriteTaskBinary",
                        new Dictionary<string, object> { { "mitre", "T1053.005" } });
                    graph.AddEdge(nid, systemNodeId, "PHRunsAs");
                    graph.AddFinding("Task", "HIGH",
                        $"Writable task binary '{taskName}': {exe}",
                        $"Replace {exe} with payload. Task runs as {runAs}.");

                    Logger.Status($"Writable task binary: {taskName} -> {exe}", "finding");
                    count++;
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Error in ScheduledTasks: {ex.Message}", "warn");
            }

            Logger.Status($"Found {count} writable task binary(ies)", count > 0 ? "finding" : "info");
        }

        private string RunSchtasks(string arguments)
        {
            try
            {
                var proc = new Process
                {
                    StartInfo = new ProcessStartInfo
                    {
                        FileName = "schtasks.exe",
                        Arguments = arguments,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    }
                };
                proc.Start();
                string output = proc.StandardOutput.ReadToEnd();
                proc.WaitForExit();
                return output;
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// Parse schtasks /query /XML output (may be concatenated XML docs).
        /// Returns (taskName, executablePath, runAsUser).
        /// </summary>
        private List<(string taskName, string exe, string runAs)> ParseTasksFromXml(string rawXml)
        {
            var results = new List<(string, string, string)>();

            // schtasks /XML output can be multiple XML documents concatenated;
            // wrap in a root element to parse safely.
            // Each task block starts with <?xml ... ?> or <Task ...>
            // Split on XML declaration boundaries.
            string[] xmlDocs = Regex.Split(rawXml, @"(?=<\?xml\s)", RegexOptions.IgnoreCase);
            if (xmlDocs.Length <= 1)
            {
                // No split — try wrapping
                xmlDocs = new[] { rawXml };
            }

            foreach (string doc in xmlDocs)
            {
                string trimmed = doc.Trim();
                if (string.IsNullOrEmpty(trimmed)) continue;
                try
                {
                    ParseSingleTaskXml(trimmed, results);
                }
                catch { }
            }

            // Fallback: use schtasks /query /FO CSV to get task names, then query each
            if (results.Count == 0)
            {
                FallbackCsvParse(results);
            }

            return results;
        }

        private void ParseSingleTaskXml(string xml, List<(string, string, string)> results)
        {
            var doc = new XmlDocument();
            doc.LoadXml(xml);

            // Task name from RegistrationInfo/URI or from the XML attribute
            var nsMgr = new XmlNamespaceManager(doc.NameTable);
            nsMgr.AddNamespace("t", "http://schemas.microsoft.com/windows/2004/02/mit/task");

            // Task name
            string taskName = doc.SelectSingleNode("//t:RegistrationInfo/t:URI", nsMgr)?.InnerText?.Trim()
                ?? doc.SelectSingleNode("//RegistrationInfo/URI")?.InnerText?.Trim() ?? "";
            if (taskName.StartsWith("\\")) taskName = taskName.TrimStart('\\');

            // RunAs user
            string runAs = doc.SelectSingleNode("//t:Principals/t:Principal/t:UserId", nsMgr)?.InnerText?.Trim()
                ?? doc.SelectSingleNode("//Principals/Principal/UserId")?.InnerText?.Trim() ?? "";

            // Executable from Actions
            XmlNodeList execNodes = doc.SelectNodes("//t:Actions/t:Exec/t:Command", nsMgr);
            if (execNodes == null || execNodes.Count == 0)
                execNodes = doc.SelectNodes("//Actions/Exec/Command");

            if (execNodes != null)
            {
                foreach (XmlNode cmd in execNodes)
                {
                    string exePath = cmd?.InnerText?.Trim().Trim('"', ' ') ?? "";
                    if (!string.IsNullOrEmpty(exePath))
                        results.Add((taskName, exePath, runAs));
                }
            }
        }

        private void FallbackCsvParse(List<(string, string, string)> results)
        {
            // Use schtasks /query /FO LIST to get per-task info
            string listOutput = RunSchtasks("/query /FO LIST /V");
            if (string.IsNullOrEmpty(listOutput)) return;

            string currentTask = null;
            string currentUser = null;
            string currentExe = null;

            foreach (string line in listOutput.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                var m = Regex.Match(line, @"^TaskName:\s+(.+)");
                if (m.Success)
                {
                    // Flush previous
                    if (currentTask != null && currentExe != null && currentUser != null)
                        results.Add((currentTask.TrimStart('\\'), currentExe, currentUser));
                    currentTask = m.Groups[1].Value.Trim();
                    currentUser = null; currentExe = null;
                    continue;
                }
                m = Regex.Match(line, @"^Run As User:\s+(.+)");
                if (m.Success && currentTask != null) { currentUser = m.Groups[1].Value.Trim(); continue; }
                m = Regex.Match(line, @"^Task To Run:\s+(.+)");
                if (m.Success && currentTask != null)
                {
                    currentExe = m.Groups[1].Value.Trim().Trim('"', ' ');
                    if (currentExe.Equals("COM handler", StringComparison.OrdinalIgnoreCase)) currentExe = null;
                }
            }
            if (currentTask != null && currentExe != null && currentUser != null)
                results.Add((currentTask.TrimStart('\\'), currentExe, currentUser));
        }
    }
}
