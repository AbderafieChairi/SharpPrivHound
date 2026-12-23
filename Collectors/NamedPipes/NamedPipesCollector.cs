using System;
using System.Collections.Generic;
using System.Linq;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors.NamedPipes
{
    public class NamedPipesCollector : ICollector
    {
        public string Name => "NamedPipes";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Enumerating named pipes and analyzing DACLs...", "info");

            var pipes = NamedPipeSecurityAnalyzer.EnumeratePipes();
            Logger.Status($"Found {pipes.Count} readable pipe(s), analyzing DACLs...", "info");

            var issues = NamedPipeSecurityAnalyzer.AnalyzePipes(pipes);
            Logger.Status($"Found {issues.Count} pipe(s) with low-priv write access, resolving process owners...", "info");

            NamedPipeSecurityAnalyzer.AttachProcessOwners(issues);

            int nodeCount = 0;
            int edgeCount = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemNodeId = graph.NewId("target", "SYSTEM");

            var lowPrivUsers = LocalAccountHelper.GetLocalUsers().FindAll(u => !u.IsAdmin);

            foreach (var issue in issues)
            {
                string pipeNodeId = graph.NewId("pipe", issue.Name);
                graph.AddNode(pipeNodeId, new[] { "PHNamedPipe" }, new Dictionary<string, object>
                {
                    { "name", $"PIPE:{issue.Name}@{graph.Hostname}" },
                    { "pipe_name", issue.Name },
                    { "pipe_path", $@"\\.\pipe\{issue.Name}" },
                    { "sddl", issue.Sddl },
                    { "has_privileged_server", issue.HasPrivilegedServer },
                    { "server_count", issue.ServerProcesses.Count },
                    { "hostname", graph.Hostname }
                });
                nodeCount++;

                if (issue.HasPrivilegedServer)
                {
                    foreach (var proc in issue.ServerProcesses.Where(p => p.IsHighPrivilege))
                    {
                        graph.AddEdge(pipeNodeId, systemNodeId, "PHRunsAs", new Dictionary<string, object>
                        {
                            { "run_account", proc.UserName },
                            { "server_process", proc.ProcessName },
                            { "server_pid", proc.Pid }
                        });
                    }
                }

                // Current-user edges
                bool currentUserHasAccess = false;
                foreach (var ace in issue.LowPrivAces)
                {
                    currentUserHasAccess = true;
                    break;
                }

                if (currentUserHasAccess)
                {
                    string severity = issue.HasPrivilegedServer ? "HIGH" : "MEDIUM";
                    string aceDesc = string.Join("; ", issue.LowPrivAces.Select(a => $"{a.Principal}:{a.Rights}"));

                    graph.AddEdge(currentUserId, pipeNodeId, "PHCanImpersonatePipe", new Dictionary<string, object>
                    {
                        { "mitre", "T1134.001" },
                        { "severity", severity },
                        { "technique", "ImpersonateNamedPipeClient" },
                        { "low_priv_access", aceDesc }
                    });
                    edgeCount++;

                    if (issue.HasPrivilegedServer)
                    {
                        var serverDesc = string.Join(", ", issue.ServerProcesses
                            .Where(p => p.IsHighPrivilege)
                            .Select(p => $"{p.ProcessName}({p.UserName})"));

                        graph.AddFinding("NamedPipe", "HIGH",
                            $"Pipe '\\\\.\\ pipe\\{issue.Name}' writable by low-priv ({aceDesc}), served by {serverDesc}",
                            $"Connect to \\\\.\\ pipe\\{issue.Name} and call ImpersonateNamedPipeClient. Tools: PrintSpoofer, RoguePotato, EfsPotato");
                    }
                    else
                    {
                        graph.AddFinding("NamedPipeNoServer", "MEDIUM",
                            $"Pipe '\\\\.\\ pipe\\{issue.Name}' writable by low-priv ({aceDesc}), no privileged server identified",
                            "Investigate the pipe's server process — if privileged, impersonation may be possible");
                    }
                }

                // ── Named-pipe instance creation / squatting ──
                if (issue.CreateInstanceAces.Count > 0)
                {
                    string squatSeverity = issue.HasPrivilegedServer ? "HIGH" : "MEDIUM";
                    string squatDesc = string.Join("; ",
                        issue.CreateInstanceAces.Select(a => $"{a.Principal}:{a.Rights}"));

                    graph.AddEdge(currentUserId, pipeNodeId, "PHCanCreatePipeInstance",
                        new Dictionary<string, object>
                        {
                            { "mitre", "T1134.001" },
                            { "technique", "Named pipe instance creation/squatting" },
                            { "severity", squatSeverity },
                            { "create_instance_access", squatDesc }
                        });
                    edgeCount++;

                    if (issue.HasPrivilegedServer)
                    {
                        var serverDesc = string.Join(", ", issue.ServerProcesses
                            .Where(p => p.IsHighPrivilege)
                            .Select(p => $"{p.ProcessName}({p.UserName})"));

                        graph.AddFinding("NamedPipeSquat", "HIGH",
                            $"Pipe '\\\\.\\ pipe\\{issue.Name}' grants FILE_CREATE_PIPE_INSTANCE to low-priv ({squatDesc}); privileged server: {serverDesc}",
                            $"Create an additional instance of \\\\.\\ pipe\\{issue.Name} (or pre-create it before the service), then call ImpersonateNamedPipeClient when a privileged client connects.");
                    }
                    else
                    {
                        graph.AddFinding("NamedPipeSquat", "MEDIUM",
                            $"Pipe '\\\\.\\ pipe\\{issue.Name}' grants FILE_CREATE_PIPE_INSTANCE to low-priv ({squatDesc}); no privileged server identified",
                            "Pre-create or add an instance of this pipe name; if a privileged client later connects, ImpersonateNamedPipeClient may yield its token.");
                    }
                }

                // Cross-user attribution: which specific non-admin users can write to this pipe
                AttributePipeToUsers(graph, issue, pipeNodeId, systemNodeId, lowPrivUsers, ref edgeCount);
            }

            // Also add non-DACL-based process info as properties on existing pipe nodes
            AddServerProcessInfo(graph, issues);

            Logger.Status($"Named pipes: {nodeCount} node(s), {edgeCount} edge(s)",
                edgeCount > 0 ? "finding" : "info");
        }

        private void AttributePipeToUsers(GraphBuilder graph, NamedPipeSecurityIssue issue,
            string pipeNodeId, string systemNodeId,
            List<LocalAccountHelper.LocalUser> lowPrivUsers, ref int edgeCount)
        {
            if (lowPrivUsers.Count == 0) return;

            foreach (var ace in issue.LowPrivAces)
            {
                List<LocalAccountHelper.LocalUser> grantedUsers = null;

                if (ace.Sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase))
                {
                    var match = lowPrivUsers.Find(u =>
                        string.Equals(u.SID, ace.Sid, StringComparison.OrdinalIgnoreCase));
                    if (match != null)
                        grantedUsers = new List<LocalAccountHelper.LocalUser> { match };
                }
                else if (IsBroadLowPrivSid(ace.Sid))
                {
                    grantedUsers = lowPrivUsers;
                }

                if (grantedUsers == null) continue;

                foreach (var user in grantedUsers)
                {
                    string userNodeId = graph.NewId("user", user.Name);
                    graph.AddNode(userNodeId, new[] { "PHLocalUser" }, new Dictionary<string, object>
                    {
                        { "name", $"USER:{user.Name}@{graph.Hostname}" },
                        { "username", user.Name },
                        { "sid", user.SID },
                        { "is_admin", false },
                        { "hostname", graph.Hostname }
                    });

                    string severity = issue.HasPrivilegedServer ? "HIGH" : "MEDIUM";
                    graph.AddEdge(userNodeId, pipeNodeId, "PHCanWritePipe", new Dictionary<string, object>
                    {
                        { "rights", ace.Rights },
                        { "granted_via", ace.Principal },
                        { "severity", severity },
                        { "mitre", "T1134.001" }
                    });
                    edgeCount++;
                }
            }

            // Cross-user attribution for named-pipe instance creation / squatting
            foreach (var ace in issue.CreateInstanceAces)
            {
                List<LocalAccountHelper.LocalUser> grantedUsers = null;

                if (ace.Sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase))
                {
                    var match = lowPrivUsers.Find(u =>
                        string.Equals(u.SID, ace.Sid, StringComparison.OrdinalIgnoreCase));
                    if (match != null)
                        grantedUsers = new List<LocalAccountHelper.LocalUser> { match };
                }
                else if (IsBroadLowPrivSid(ace.Sid))
                {
                    grantedUsers = lowPrivUsers;
                }

                if (grantedUsers == null) continue;

                foreach (var user in grantedUsers)
                {
                    string userNodeId = graph.NewId("user", user.Name);
                    graph.AddNode(userNodeId, new[] { "PHLocalUser" }, new Dictionary<string, object>
                    {
                        { "name", $"USER:{user.Name}@{graph.Hostname}" },
                        { "username", user.Name },
                        { "sid", user.SID },
                        { "is_admin", false },
                        { "hostname", graph.Hostname }
                    });

                    string severity = issue.HasPrivilegedServer ? "HIGH" : "MEDIUM";
                    graph.AddEdge(userNodeId, pipeNodeId, "PHCanCreatePipeInstance", new Dictionary<string, object>
                    {
                        { "rights", ace.Rights },
                        { "granted_via", ace.Principal },
                        { "severity", severity },
                        { "technique", "Named pipe instance creation/squatting" },
                        { "mitre", "T1134.001" }
                    });
                    edgeCount++;
                }
            }
        }

        private void AddServerProcessInfo(GraphBuilder graph, List<NamedPipeSecurityIssue> issues)
        {
            foreach (var issue in issues)
            {
                foreach (var proc in issue.ServerProcesses)
                {
                    if (proc.Pid <= 0 || !proc.IsHighPrivilege) continue;

                    string procNodeId = graph.NewId("pipeproc", $"{issue.Name}_{proc.Pid}");
                    graph.AddNode(procNodeId, new[] { "PHPipeServer" }, new Dictionary<string, object>
                    {
                        { "name", $"PIPESVR:{proc.ProcessName}({proc.Pid})@{graph.Hostname}" },
                        { "process_name", proc.ProcessName },
                        { "pid", proc.Pid },
                        { "run_account", proc.UserName },
                        { "pipe_name", issue.Name },
                        { "hostname", graph.Hostname }
                    });

                    string pipeNodeId = graph.NewId("pipe", issue.Name);
                    graph.AddEdge(procNodeId, pipeNodeId, "PHServes", new Dictionary<string, object>
                    {
                        { "run_account", proc.UserName }
                    });
                }
            }
        }

        private static bool IsBroadLowPrivSid(string sid)
        {
            return sid == "S-1-1-0" ||      // Everyone
                   sid == "S-1-5-11" ||     // Authenticated Users
                   sid == "S-1-5-32-545" || // Users
                   sid == "S-1-5-4" ||      // Interactive
                   sid == "S-1-5-2" ||      // Network
                   sid == "S-1-5-7";        // Anonymous Logon
        }
    }
}
