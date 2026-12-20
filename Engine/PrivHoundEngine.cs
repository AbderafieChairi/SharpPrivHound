using System;
using System.Collections.Generic;
using System.IO;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Engine
{
    public class PrivHoundEngine
    {
        private readonly GraphBuilder _graph;
        private readonly List<ICollector> _collectors;

        public PrivHoundEngine(string hostname)
        {
            _graph = new GraphBuilder(hostname);
            _collectors = new List<ICollector>();
        }

        public void RegisterCollector(ICollector collector)
        {
            _collectors.Add(collector);
        }

        public void Run(IEnumerable<string> skipChecks)
        {
            Run(skipChecks, null, false);
        }

        public void Run(IEnumerable<string> skipChecks,
            IEnumerable<string> selectedModules,
            bool printConsole)
        {
            InitializeCoreNodes();

            var skipSet = new HashSet<string>(skipChecks, StringComparer.OrdinalIgnoreCase);
            HashSet<string> selectedSet = selectedModules == null
                ? null
                : new HashSet<string>(selectedModules, StringComparer.OrdinalIgnoreCase);

            foreach (var collector in _collectors)
            {
                if (skipSet.Contains(collector.Name))
                {
                    Logger.Status($"Skipping {collector.Name}", "warn");
                    continue;
                }
                if (selectedSet != null && !selectedSet.Contains(collector.Name))
                    continue;

                try
                {
                    _graph.BeginCollector();
                    collector.Execute(_graph);
                    if (printConsole)
                        collector.PrintConsole(_graph);
                }
                catch (Exception ex)
                {
                    string code = Logger.ClassifyException(ex);
                    Logger.CollectorDiagnostic(collector.Name, "Execute", ex);
                    _graph.AddDiagnostic(collector.Name, "Execute", code,
                        code == "ACCESS_DENIED" ? "WARN" : "ERROR",
                        Logger.SafeExceptionMessage(ex), exception: ex);
                }
            }
        }

        public void Export(string path, bool includeSecrets = false)
        {
            try
            {
                ExportHelpers.ExportOpenGraphJson(_graph, path, includeSecrets);
                Logger.Summary("\n  === COLLECTION COMPLETE ===", ConsoleColor.Green);
                Logger.Status($"Nodes: {_graph.Nodes.Count} | Edges: {_graph.Edges.Count} | Findings: {_graph.Findings.Count}", "info");
                Logger.Summary($"\n  Output: {path}", ConsoleColor.Green);
            }
            catch (Exception ex)
            {
                string code = Logger.ClassifyException(ex);
                if (ex is InvalidDataException)
                    code = "GRAPH_VALIDATION_FAILED";
                Logger.CollectorDiagnostic("Export", "ValidateAndWrite", ex, path);
                _graph.AddDiagnostic("Export", "ValidateAndWrite", code,
                    "ERROR", Logger.SafeExceptionMessage(ex), path, ex);
                Logger.Error($"Export aborted: {code}");
            }
        }

        private void InitializeCoreNodes()
        {
            Logger.Status("Creating core nodes...");

            string currentDomain = Environment.UserDomainName;
            string currentUsername = Environment.UserName;
            
            // Current User
            string currentUserId = _graph.NewId("user", currentUsername);
            _graph.AddNode(currentUserId, new[] { "PHUser" }, new Dictionary<string, object>
            {
                { "name", $"{currentDomain}\\{currentUsername}@{_graph.Hostname}".ToUpper() },
                { "username", currentUsername },
                { "domain", currentDomain },
                { "hostname", _graph.Hostname }
            });

            // SYSTEM
            string systemNodeId = _graph.NewId("target", "SYSTEM");
            _graph.AddNode(systemNodeId, new[] { "PHPrivTarget" }, new Dictionary<string, object>
            {
                { "name", $"NT AUTHORITY\\SYSTEM@{_graph.Hostname}".ToUpper() },
                { "hostname", _graph.Hostname },
                { "account", "NT AUTHORITY\\SYSTEM" }
            });

            // Local Admin
            string adminNodeId = _graph.NewId("target", "LocalAdmin");
            _graph.AddNode(adminNodeId, new[] { "PHPrivTarget" }, new Dictionary<string, object>
            {
                { "name", $"LOCAL ADMINISTRATOR@{_graph.Hostname}".ToUpper() },
                { "hostname", _graph.Hostname },
                { "account", "BUILTIN\\Administrators" }
            });

            // Computer
            string computerNodeId = _graph.NewId("computer", _graph.Hostname);
            _graph.AddNode(computerNodeId, new[] { "PHEndpoint" }, new Dictionary<string, object>
            {
                { "name", _graph.Hostname },
                { "hostname", _graph.Hostname },
                { "os_version", Environment.OSVersion.Version.ToString() }
            });

            _graph.AddEdge(computerNodeId, systemNodeId, "PHHosts");
            _graph.AddEdge(computerNodeId, adminNodeId, "PHHosts");
            _graph.AddEdge(currentUserId, computerNodeId, "PHHasSessionOn");
        }
    }
}
