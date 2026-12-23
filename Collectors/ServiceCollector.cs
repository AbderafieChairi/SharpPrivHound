using System;
using System.Collections.Generic;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    /// <summary>
    /// Covers checks 1-3 and 29 from PrivHound.ps1:
    ///   1. Weak service permissions (SDDL canModify + writable binary)
    ///   2. Unquoted service paths
    ///   3. DLL hijacking via writable PATH dirs
    ///  29. Service recovery action writable binaries
    /// </summary>
    public class ServiceCollector : ICollector
    {
        public string Name => "Services";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        private readonly string[] _systemAccounts =
            { "SYSTEM", "LocalSystem", "NT AUTHORITY\\SYSTEM" };

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Checking weak service permissions...", "info");
            int count = 0;
            var services = GetAllServices();

            CheckWeakServicePermissions(graph, services, ref count);
            CheckUnquotedPaths(graph, services, ref count);
            CheckDLLHijacking(graph);
            CheckServiceDirectoryHijacking(graph, services);
            CheckServiceRecoveryActions(graph, services);
            CheckWritableServiceRegistryKeys(graph, services);
            AttributeServicePrivsToLowPrivUsers(graph, services);
            AttributeWritableBinariesToUsers(graph, services);
            AttributeWritableRegistryKeysToUsers(graph, services);
            // Emit deferred start/stop edges last, once every non-admin takeover of a
            // service is known, so they only attach to genuinely exploitable services.
            FlushLowServiceEdges(graph);
        }

        // ── Per-user attribution ─────────────────────────────────────
        // List all local users; for every user that is NOT a local admin but
        // that holds some privilege over a service (directly by SID or via a
        // broad low-priv group in the service DACL), add a user node + edge.
        private static readonly HashSet<string> _broadLowPrivAliases =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { "BU", "AU", "IU", "SU", "WD", "AN", "LG" }; // Users, Auth Users, Interactive, Service, Everyone, Anonymous, Logon

        // Start/stop (PHCanStartService / PHCanStopService) are NOT escalation
        // primitives on their own — launching an unmodified service only runs its
        // existing (benign) binary as the run account. We therefore defer these edges:
        // buffer them here and only emit (FlushLowServiceEdges) the ones whose service a
        // non-admin local user can actually take over (recorded in the set below). This
        // stops a non-admin's broad "can start service X" rights from forming a bogus
        // PHLocalUser -> service -> SYSTEM path in shortest-path queries.
        private struct PendingLowServiceEdge
        {
            public string UserNodeId;
            public string SvcNodeId;
            public string Kind;          // PHCanStartService / PHCanStopService
            public string Rights;
            public string ViaPrincipal;
            public PendingLowServiceEdge(string userNodeId, string svcNodeId, string kind,
                string rights, string viaPrincipal)
            {
                UserNodeId = userNodeId; SvcNodeId = svcNodeId; Kind = kind;
                Rights = rights; ViaPrincipal = viaPrincipal;
            }
        }

        private readonly List<PendingLowServiceEdge> _pendingLowServiceEdges =
            new List<PendingLowServiceEdge>();

        // Service node ids that at least one NON-admin local user can take over
        // (change config / rewrite DACL / replace the binary). Only these services'
        // buffered start/stop edges are emitted.
        private readonly HashSet<string> _nonAdminExploitableSvcNodeIds =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        private void AttributeServicePrivsToLowPrivUsers(GraphBuilder graph, List<ServiceInfo> services)
        {
            Logger.Status("Attributing service privileges to low-privilege local users...", "info");

            var localUsers = LocalAccountHelper.GetLocalUsers();
            var lowPrivUsers = localUsers.FindAll(u => !u.IsAdmin);
            if (lowPrivUsers.Count == 0)
            {
                Logger.Status("No non-admin local users to attribute service privileges to.", "info");
                return;
            }

            int count = 0;
            string systemNodeId = graph.NewId("target", "SYSTEM");

            foreach (var svc in services)
            {
                string sddl = GetServiceSddl(svc.Name);
                if (string.IsNullOrEmpty(sddl)) continue;

                // Parse allow ACEs: (A;flags;rights;object;inherit;principal)
                foreach (Match ace in Regex.Matches(sddl, @"\(A;[^;]*;([A-Za-z]*);[^;]*;[^;]*;([^)]+)\)"))
                {
                    string rights = ace.Groups[1].Value;
                    string principal = ace.Groups[2].Value.Trim();
                    if (string.IsNullOrEmpty(rights)) continue;

                    var privEdges = GetServicePrivEdges(rights);
                    if (privEdges.Count == 0) continue; // query/read-only — nothing to graph

                    // Which non-admin users does this ACE actually grant to?
                    List<LocalAccountHelper.LocalUser> granted = null;

                    if (principal.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
                    {
                        var u = lowPrivUsers.Find(x =>
                            string.Equals(x.SID, principal, StringComparison.OrdinalIgnoreCase));
                        if (u != null) granted = new List<LocalAccountHelper.LocalUser> { u };
                        // A SID that resolves to an admin or to a group we can't expand → skip.
                    }
                    else if (_broadLowPrivAliases.Contains(principal))
                    {
                        // Broad group — every non-admin local user is a member.
                        granted = lowPrivUsers;
                    }
                    // Any other alias (BA/SY/PU/LA/...) is privileged or unexpandable → skip.

                    if (granted == null) continue;

                    foreach (var user in granted)
                    {
                        if (AddUserServicePrivilege(graph, user, svc, rights, privEdges, principal, systemNodeId))
                            count++;
                    }
                }
            }

            Logger.Status($"Attributed {count} low-priv user→service privilege edge(s).",
                count > 0 ? "finding" : "info");
        }

        // ── Cross-user writable service binaries ──────────────────────
        // For every service, check whether its on-disk binary is writable by a
        // non-admin local user OTHER than the service's own run account. Emits a
        // PHCanWriteServiceBinary edge user -> service (replace the binary => RunAs).
        // This generalizes the current-user binary check in
        // CheckWeakServicePermissions to every local user, via the file DACL.
        private void AttributeWritableBinariesToUsers(GraphBuilder graph, List<ServiceInfo> services)
        {
            Logger.Status("Checking service binaries writable by other local users...", "info");
            var lowPrivUsers = LocalAccountHelper.GetLocalUsers().FindAll(u => !u.IsAdmin);
            if (lowPrivUsers.Count == 0)
            {
                Logger.Status("No non-admin local users to attribute writable binaries to.", "info");
                return;
            }

            int count = 0;
            string systemNodeId = graph.NewId("target", "SYSTEM");

            foreach (var svc in services)
            {
                foreach (var b in GetServiceBinaries(svc))
                {
                    foreach (var w in AclHelpers.GetNonAdminWriters(b.Item1, lowPrivUsers, svc.StartName))
                    {
                        if (AddUserWritableBinary(graph, w.Item1, svc, b.Item1, w.Item2, systemNodeId))
                            count++;
                    }
                }
            }

            Logger.Status($"Found {count} cross-user writable service binary edge(s).",
                count > 0 ? "finding" : "info");
        }

        private bool AddUserWritableBinary(GraphBuilder graph, LocalAccountHelper.LocalUser user,
            ServiceInfo svc, string bin, string via, string systemNodeId)
        {
            string userNodeId = graph.AddNode("user", user.Name, new[] { "PHLocalUser" }, new Dictionary<string, object>
            {
                { "username", user.Name },
                { "sid", user.SID },
                { "is_admin", false },
            });

            string svcNodeId = graph.AddNode("service", svc.Name, new[] { "PHService" }, new Dictionary<string, object>
            {
                { "service_name", svc.Name },
                { "display_name", svc.DisplayName },
                { "start_name", svc.StartName },
                { "binary_path", svc.PathName },
            });

            if (IsSystemAccount(svc.StartName))
                graph.AddEdge(svcNodeId, systemNodeId, "PHRunsAs",
                    new Dictionary<string, object> { { "run_account", svc.StartName } });

            graph.AddEdge(userNodeId, svcNodeId, "PHCanWriteServiceBinary", new Dictionary<string, object>
            {
                { "binary", bin },
                { "granted_via", via },
                { "severity", "HIGH" },
                { "mitre", "T1574.010" }
            });

            // A non-admin can replace this service's binary => genuine takeover, so its
            // buffered start/stop edges are allowed through in FlushLowServiceEdges.
            _nonAdminExploitableSvcNodeIds.Add(svcNodeId);

            graph.AddFinding("SvcBinCrossUser", "HIGH",
                $"Service '{svc.Name}' binary '{bin}' is writable by non-admin user '{user.Name}' (via {via})",
                $"As {user.Name}: replace {bin}, then (re)start {svc.Name}");
            return true;
        }

        // One granted service right that is worth graphing, as a specific edge.
        private struct ServicePrivEdge
        {
            public string Kind;      // e.g. PHCanChangeServiceConf
            public bool   IsHigh;    // true = service-takeover (config/DACL/owner/generic-write)
            public ServicePrivEdge(string kind, bool high) { Kind = kind; IsHigh = high; }
        }

        /// <summary>
        /// Map an SDDL rights mask to specific service-privilege edges:
        ///   DC            -> PHCanChangeServiceConf  (HIGH - repoint the binary)
        ///   WD/WO/GA/GW   -> PHCanWriteService       (HIGH - rewrite DACL/owner => takeover)
        ///   RP            -> PHCanStartService        (low)
        ///   WP            -> PHCanStopService         (low)
        /// CR (user-defined control) and pure query/read rights are ignored: CR is
        /// granted to broad groups on virtually every service, so graphing it would
        /// attribute every service to every non-admin user.
        /// </summary>
        private static List<ServicePrivEdge> GetServicePrivEdges(string rights)
        {
            var tokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i + 2 <= rights.Length; i += 2)
                tokens.Add(rights.Substring(i, 2));

            var edges = new List<ServicePrivEdge>();
            var seen  = new HashSet<string>();
            void Add(string kind, bool high) { if (seen.Add(kind)) edges.Add(new ServicePrivEdge(kind, high)); }

            if (tokens.Contains("DC")) Add("PHCanChangeServiceConf", true);
            if (tokens.Contains("WD") || tokens.Contains("WO") ||
                tokens.Contains("GA") || tokens.Contains("GW")) Add("PHCanWriteService", true);
            if (tokens.Contains("RP")) Add("PHCanStartService", false);
            if (tokens.Contains("WP")) Add("PHCanStopService", false);

            return edges;
        }

        private bool AddUserServicePrivilege(GraphBuilder graph, LocalAccountHelper.LocalUser user,
            ServiceInfo svc, string rights, List<ServicePrivEdge> privEdges, string viaPrincipal, string systemNodeId)
        {
            string userNodeId = graph.AddNode("user", user.Name, new[] { "PHLocalUser" }, new Dictionary<string, object>
            {
                { "username", user.Name },
                { "sid", user.SID },
                { "is_admin", false },
            });

            string svcNodeId = graph.AddNode("service", svc.Name, new[] { "PHService" }, new Dictionary<string, object>
            {
                { "service_name", svc.Name },
                { "display_name", svc.DisplayName },
                { "start_name", svc.StartName },
                { "binary_path", svc.PathName },
            });

            if (IsSystemAccount(svc.StartName))
                graph.AddEdge(svcNodeId, systemNodeId, "PHRunsAs",
                    new Dictionary<string, object> { { "run_account", svc.StartName } });

            bool anyHigh = false;
            foreach (var pe in privEdges)
            {
                if (pe.IsHigh)
                {
                    anyHigh = true;
                    graph.AddEdge(userNodeId, svcNodeId, pe.Kind, new Dictionary<string, object>
                    {
                        { "rights", rights },
                        { "granted_via", viaPrincipal },
                        { "severity", "HIGH" },
                        { "mitre", "T1574.011" }
                    });
                }
                else
                {
                    // Low (start/stop): defer — only kept if some non-admin can take
                    // this service over (see FlushLowServiceEdges).
                    _pendingLowServiceEdges.Add(
                        new PendingLowServiceEdge(userNodeId, svcNodeId, pe.Kind, rights, viaPrincipal));
                }
            }

            // A non-admin holds a takeover-grade right here, so this service's buffered
            // start/stop edges are allowed through.
            if (anyHigh) _nonAdminExploitableSvcNodeIds.Add(svcNodeId);

            // Only the takeover rights (change-config / write) warrant a finding;
            // start/stop edges are graphed but not reported as findings (too noisy).
            if (anyHigh)
            {
                graph.AddFinding("SvcUserPriv", "HIGH",
                    $"Non-admin user '{user.Name}' has config-control rights ({rights}) over service '{svc.Name}' via {viaPrincipal}",
                    $"As {user.Name}: sc config {svc.Name} binpath= \"cmd /c payload\"");
            }
            return true;
        }

        // Emit the deferred start/stop (low) service edges, but only for services that
        // some non-admin local user can actually take over. On a service nobody low-priv
        // can take over, "can start/stop" is not an escalation step, so the edge is
        // dropped to keep it out of shortest-path-to-SYSTEM results.
        private void FlushLowServiceEdges(GraphBuilder graph)
        {
            int kept = 0, dropped = 0;
            foreach (var e in _pendingLowServiceEdges)
            {
                if (!_nonAdminExploitableSvcNodeIds.Contains(e.SvcNodeId)) { dropped++; continue; }

                graph.AddEdge(e.UserNodeId, e.SvcNodeId, e.Kind, new Dictionary<string, object>
                {
                    { "rights", e.Rights },
                    { "granted_via", e.ViaPrincipal },
                    { "severity", "LOW" },
                    { "mitre", "T1569.002" }
                });
                kept++;
            }
            _pendingLowServiceEdges.Clear();

            Logger.Status(
                $"Service start/stop edges: {kept} kept (service is non-admin takeover-able), " +
                $"{dropped} dropped (no non-admin takeover).", "info");
        }

        // sc.exe sdshow is spawned per service by both CanModifyServiceSddl and the
        // attribution pass; on a box with hundreds of services that is a lot of
        // process launches (slow as a low-priv user). Memoise per service name.
        private readonly Dictionary<string, string> _sddlCache =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        private string GetServiceSddl(string serviceName)
        {
            if (_sddlCache.TryGetValue(serviceName, out string cached)) return cached;
            string result = QueryServiceSddl(serviceName);
            _sddlCache[serviceName] = result;
            return result;
        }

        private string QueryServiceSddl(string serviceName)
        {
            try
            {
                var proc = new System.Diagnostics.Process
                {
                    StartInfo = new System.Diagnostics.ProcessStartInfo
                    {
                        FileName = "sc.exe",
                        Arguments = $"sdshow {serviceName}",
                        RedirectStandardOutput = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    }
                };
                proc.Start();
                string sddl = proc.StandardOutput.ReadToEnd().Trim();
                proc.WaitForExit();
                return sddl;
            }
            catch { return null; }
        }

        // ── CHECK 1 ──────────────────────────────────────────────────
        private void CheckWeakServicePermissions(GraphBuilder graph, List<ServiceInfo> services, ref int count)
        {
            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemNodeId = graph.NewId("target", "SYSTEM");
            var unprivSids = AclHelpers.BuildUnprivilegedSids();

            foreach (var svc in services)
            {
                bool canModify = CanModifyServiceSddl(svc.Name);

                // Each (path,label,reason) binary an unprivileged principal can
                // overwrite — includes the svchost ServiceDll, and (via
                // GetWritableTargetReason) a binary that is itself read-only but
                // sits in a directory that permits file replacement.
                var writableBins = new List<Tuple<string, string, string>>();
                foreach (var b in GetServiceBinaries(svc))
                {
                    string reason = AclHelpers.GetWritableTargetReason(b.Item1, unprivSids);
                    if (!string.IsNullOrEmpty(reason))
                        writableBins.Add(Tuple.Create(b.Item1, b.Item2, reason));
                }
                bool binWritable = writableBins.Count > 0;

                if (!canModify && !binWritable) continue;

                bool isSystem = IsSystemAccount(svc.StartName);
                string nid = graph.AddNode("service", svc.Name, new[] { "PHService" }, new Dictionary<string, object>
                {
                    { "service_name", svc.Name },
                    { "display_name", svc.DisplayName },
                    { "start_name", svc.StartName },
                    { "binary_path", svc.PathName },
                    { "can_modify", canModify },
                    { "bin_writable", binWritable }
                });

                if (isSystem)
                    graph.AddEdge(nid, systemNodeId, "PHRunsAs",
                        new Dictionary<string, object> { { "run_account", svc.StartName } });

                if (canModify)
                {
                    graph.AddEdge(currentUserId, nid, "PHCanModifyService",
                        new Dictionary<string, object> { { "technique", "sc config binpath" }, { "mitre", "T1574.011" } });
                    graph.AddFinding("SvcConfig", "HIGH", $"Modifiable service configuration for '{svc.Name}' (Check 1)", "sc config binpath= \"cmd.exe /c payload\"");
                    count++;
                }

                foreach (var wb in writableBins)
                {
                    graph.AddEdge(currentUserId, nid, "PHCanWriteServiceBinary",
                        new Dictionary<string, object>
                        {
                            { "technique", "Replace binary" },
                            { "binary", wb.Item1 },
                            { "binary_kind", wb.Item2 },
                            { "writable_via", wb.Item3 },
                            { "mitre", "T1574.010" }
                        });
                    graph.AddFinding("SvcBin", "HIGH",
                        $"Writable service {wb.Item2} for '{svc.Name}': {wb.Item1} ({wb.Item3})",
                        "Replace binary with payload");
                    count++;
                }
            }

            Logger.Status($"Found {count} service permission issue(s)", count > 0 ? "finding" : "info");
        }

        // ── CHECK 2 ──────────────────────────────────────────────────
        private void CheckUnquotedPaths(GraphBuilder graph, List<ServiceInfo> services, ref int count)
        {
            Logger.Status("Checking unquoted service paths...", "info");
            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemNodeId = graph.NewId("target", "SYSTEM");

            foreach (var svc in services)
            {
                string path = svc.PathName;
                if (string.IsNullOrEmpty(path)) continue;
                if (path.StartsWith("\"")) continue;
                if (!path.Contains(" ")) continue;
                if (path.StartsWith(@"C:\Windows\system32\", StringComparison.OrdinalIgnoreCase)) continue;

                // Build up path tokens and find writable intermediate dir
                string build = "";
                string hijack = null;
                string[] parts = path.Split(' ');

                foreach (string part in parts)
                {
                    build = string.IsNullOrEmpty(build) ? part : build + " " + part;
                    if (Regex.IsMatch(build, "\\.exe$", RegexOptions.IgnoreCase)) break;

                    string dir = Path.GetDirectoryName(build);
                    if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir))
                    {
                        if (AclHelpers.TestWritableAcl(dir))
                        {
                            hijack = build + ".exe";
                            break;
                        }
                    }
                }

                if (hijack == null) continue;

                string nid = graph.AddNode("unquoted", svc.Name, new[] { "PHUnquotedPath" }, new Dictionary<string, object>
                {
                    { "service_name", svc.Name },
                    { "original_path", svc.PathName },
                    { "hijack_path", hijack },
                    { "start_name", svc.StartName },
                });

                graph.AddEdge(currentUserId, nid, "PHCanHijackPath",
                    new Dictionary<string, object> { { "hijack_path", hijack }, { "mitre", "T1574.009" } });

                if (IsSystemAccount(svc.StartName))
                    graph.AddEdge(nid, systemNodeId, "PHRunsAs",
                        new Dictionary<string, object> { { "run_account", svc.StartName } });

                graph.AddFinding("Unquoted", "HIGH", $"Unquoted path '{svc.Name}': {svc.PathName}", $"Place {hijack}");
                count++;
            }

            Logger.Status($"Found {count} unquoted path(s)", count > 0 ? "finding" : "info");
        }

        // ── CHECK 3 ──────────────────────────────────────────────────
        private void CheckDLLHijacking(GraphBuilder graph)
        {
            Logger.Status("Checking writable PATH dirs for DLL hijacking...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemNodeId = graph.NewId("target", "SYSTEM");

            string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
            foreach (string dir in pathEnv.Split(';'))
            {
                if (string.IsNullOrWhiteSpace(dir)) continue;
                if (dir.StartsWith(@"C:\Windows", StringComparison.OrdinalIgnoreCase)) continue;
                if (!Directory.Exists(dir)) continue;

                if (AclHelpers.TestWritableAcl(dir))
                {
                    string nid = graph.AddNode("pathdir", dir, new[] { "PHDirectory" }, new Dictionary<string, object>
                    {
                        { "directory", dir },
                        { "is_service_dir", false },
                        { "is_writable", true },
                    });
                    graph.AddEdge(currentUserId, nid, "PHCanWriteTo",
                        new Dictionary<string, object> { { "mitre", "T1574.001" } });
                    graph.AddEdge(nid, systemNodeId, "PHDLLHijackTo");
                    graph.AddFinding("DLLHijack", "MEDIUM", $"Writable PATH dir: {dir}", "Plant DLL matching a name searched by a SYSTEM service");
                    count++;
                    Logger.Status($"Writable PATH dir: {dir}", "finding");
                }
            }

            Logger.Status($"Found {count} writable PATH dir(s)", count > 0 ? "finding" : "info");
        }

        // ── Service binary-directory DLL planting ─────────────────────
        // A service's own binary directory is searched first for DLLs it loads.
        // If that directory lets an unprivileged principal create files, a planted
        // DLL (matching one the binary imports or lazily loads, or a side-by-side
        // name) is loaded into a SYSTEM-run process. This complements the %PATH%
        // scan, which only looks at PATH directories, not the service's own folder.
        private void CheckServiceDirectoryHijacking(GraphBuilder graph, List<ServiceInfo> services)
        {
            Logger.Status("Checking service binary directories for DLL planting...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemNodeId = graph.NewId("target", "SYSTEM");
            var unprivSids = AclHelpers.BuildUnprivilegedSids();
            var seenDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var svc in services)
            {
                // Only privileged run accounts make the dir worth planting against.
                if (!IsSystemAccount(svc.StartName)) continue;

                foreach (var b in GetServiceBinaries(svc))
                {
                    string dir = Path.GetDirectoryName(b.Item1);
                    if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) continue;
                    // System dirs are protected; skip to avoid noise.
                    if (dir.StartsWith(@"C:\Windows", StringComparison.OrdinalIgnoreCase)) continue;
                    if (!seenDirs.Add(dir)) continue;

                    // A non-existent DLL path makes GetWritableTargetReason test the
                    // directory's create rights — i.e. "can an unpriv user plant here".
                    string probe = Path.Combine(dir, "__privhound_probe.dll");
                    string reason = AclHelpers.GetWritableTargetReason(probe, unprivSids);
                    if (string.IsNullOrEmpty(reason)) continue;

                    string nid = graph.AddNode("svcdir", dir, new[] { "PHDirectory" }, new Dictionary<string, object>
                    {
                        { "directory", dir },
                        { "is_service_dir", true },
                        { "is_writable", true },
                        { "service_name", svc.Name },
                        { "start_name", svc.StartName },
                    });

                    graph.AddEdge(currentUserId, nid, "PHCanWriteTo",
                        new Dictionary<string, object> { { "granted_via", reason }, { "mitre", "T1574.001" } });
                    graph.AddEdge(nid, systemNodeId, "PHDLLHijackTo",
                        new Dictionary<string, object> { { "via_service", svc.Name } });

                    graph.AddFinding("SvcDirHijack", "HIGH",
                        $"Service '{svc.Name}' ({svc.StartName}) {b.Item2} directory is writable: {dir} ({reason})",
                        $"Plant a DLL loaded by {Path.GetFileName(b.Item1)} into {dir}, then restart {svc.Name}");
                    count++;
                    Logger.Status($"Writable service dir: {svc.Name} -> {dir}", "finding");
                }
            }

            Logger.Status($"Found {count} writable service binary director(ies)", count > 0 ? "finding" : "info");
        }

        // ── CHECK 29 ─────────────────────────────────────────────────
        private void CheckServiceRecoveryActions(GraphBuilder graph, List<ServiceInfo> services)
        {
            Logger.Status("Checking service failure recovery commands...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemNodeId = graph.NewId("target", "SYSTEM");
            var unprivSids = AclHelpers.BuildUnprivilegedSids();

            foreach (var svc in services)
            {
                try
                {
                    // Use sc.exe qfailure to get recovery command
                    var proc = new System.Diagnostics.Process
                    {
                        StartInfo = new System.Diagnostics.ProcessStartInfo
                        {
                            FileName = "sc.exe",
                            Arguments = $"qfailure {svc.Name} 2",
                            RedirectStandardOutput = true,
                            UseShellExecute = false,
                            CreateNoWindow = true
                        }
                    };
                    proc.Start();
                    string output = proc.StandardOutput.ReadToEnd();
                    proc.WaitForExit();

                    var match = Regex.Match(output, @"COMMAND\s+LINE[^:]*:\s*(.+)", RegexOptions.IgnoreCase);
                    if (!match.Success) continue;

                    string cmdLine = match.Groups[1].Value.Trim();
                    if (string.IsNullOrEmpty(cmdLine)) continue;

                    string recoveryBin = NormalizeNtPath(ExtractBinaryFromPathName(cmdLine));
                    if (string.IsNullOrEmpty(recoveryBin) || !File.Exists(recoveryBin)) continue;

                    string recoveryReason = AclHelpers.GetWritableTargetReason(recoveryBin, unprivSids);
                    if (!string.IsNullOrEmpty(recoveryReason))
                    {
                        bool isSystem = IsSystemAccount(svc.StartName);
                        string nid = graph.AddNode("service", svc.Name, new[] { "PHService" }, new Dictionary<string, object>
                        {
                            { "service_name", svc.Name },
                            { "start_name", svc.StartName },
                            { "binary_path", svc.PathName },
                            { "recovery_command", cmdLine },
                            { "recovery_binary", recoveryBin },
                        });

                        if (isSystem)
                            graph.AddEdge(nid, systemNodeId, "PHRunsAs",
                                new Dictionary<string, object> { { "run_account", svc.StartName } });

                        graph.AddEdge(currentUserId, nid, "PHCanWriteRecoveryBin",
                            new Dictionary<string, object>
                            {
                                { "recovery_binary", recoveryBin },
                                { "recovery_command", cmdLine },
                                { "writable_via", recoveryReason },
                                { "mitre", "T1574.010" }
                            });

                        graph.AddFinding("SvcRecovery", "HIGH",
                            $"Service '{svc.Name}' recovery binary writable: {recoveryBin} ({recoveryReason})",
                            $"Replace {recoveryBin}, crash service with 'sc stop {svc.Name}'");
                        count++;
                        Logger.Status($"Writable recovery binary: {svc.Name} -> {recoveryBin}", "finding");
                    }
                }
                catch { }
            }

            Logger.Status($"Found {count} writable service recovery binary(ies)", count > 0 ? "finding" : "info");
        }

        // ── Writable service registry keys ───────────────────────────
        // The service configuration lives under
        // HKLM\SYSTEM\CurrentControlSet\Services\<name>. If a non-admin can set
        // values on that key, they can repoint ImagePath (or ServiceDll) with no
        // SERVICE_CHANGE_CONFIG right on the service object at all — invisible to
        // the sc.exe sdshow DACL checks above. Common via sloppy GPO/installer ACLs.
        private void CheckWritableServiceRegistryKeys(GraphBuilder graph, List<ServiceInfo> services)
        {
            Logger.Status("Checking service registry keys for unprivileged write access...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemNodeId = graph.NewId("target", "SYSTEM");

            var unprivSids = AclHelpers.BuildUnprivilegedSids();
            // KEY_SET_VALUE (0x2) == RawFileWriteData; plus WRITE_DAC / WRITE_OWNER.
            uint desired = AclHelpers.RawFileWriteData | AclHelpers.RawWriteDac | AclHelpers.RawWriteOwner;

            foreach (var svc in services)
            {
                try
                {
                    using var key = Registry.LocalMachine.OpenSubKey(
                        $@"SYSTEM\CurrentControlSet\Services\{svc.Name}",
                        RegistryKeyPermissionCheck.ReadSubTree,
                        RegistryRights.ReadPermissions);
                    if (key == null) continue;

                    byte[] sdBin = key.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner)
                        .GetSecurityDescriptorBinaryForm();
                    if (sdBin == null || sdBin.Length == 0) continue;

                    var desc = new RawSecurityDescriptor(sdBin, 0);
                    string trustee = AclHelpers.FindWriteTrustee(desc, unprivSids, desired);
                    if (string.IsNullOrEmpty(trustee)) continue;

                    bool isSystem = IsSystemAccount(svc.StartName);
                    string nid = graph.AddNode("service", svc.Name, new[] { "PHService" }, new Dictionary<string, object>
                    {
                        { "service_name", svc.Name },
                        { "display_name", svc.DisplayName },
                        { "start_name", svc.StartName },
                        { "binary_path", svc.PathName },
                        { "regkey_writable", true }
                    });

                    if (isSystem)
                        graph.AddEdge(nid, systemNodeId, "PHRunsAs",
                            new Dictionary<string, object> { { "run_account", svc.StartName } });

                    graph.AddEdge(currentUserId, nid, "PHCanWriteServiceRegistry",
                        new Dictionary<string, object>
                        {
                            { "technique", "Set ImagePath value on service registry key" },
                            { "granted_via", trustee },
                            { "mitre", "T1574.011" }
                        });

                    graph.AddFinding("SvcRegKey", "HIGH",
                        $"Service '{svc.Name}' registry key is writable by unprivileged SID {trustee}",
                        $"reg add HKLM\\SYSTEM\\CurrentControlSet\\Services\\{svc.Name} /v ImagePath /t REG_EXPAND_SZ /d \"cmd /c payload\" /f, then restart {svc.Name}");
                    count++;
                    Logger.Status($"Writable service registry key: {svc.Name} (via {trustee})", "finding");
                }
                catch { }
            }

            Logger.Status($"Found {count} writable service registry key(s)", count > 0 ? "finding" : "info");
        }

        // ── Cross-user writable service registry keys ─────────────────
        // CheckWritableServiceRegistryKeys attributes the writable key to the current
        // (foothold) user as PHUser. This pass additionally attributes it to every
        // NON-admin local user the key's DACL actually grants write to — directly by
        // SID or via a broad low-priv group — so the PHCanWriteServiceRegistry edge
        // starts at the real PHLocalUser trustee and participates in cross-user
        // (PHLocalUser -> service -> SYSTEM) paths, exactly like the writable-binary pass.
        private void AttributeWritableRegistryKeysToUsers(GraphBuilder graph, List<ServiceInfo> services)
        {
            Logger.Status("Checking service registry keys writable by other local users...", "info");
            var lowPrivUsers = LocalAccountHelper.GetLocalUsers().FindAll(u => !u.IsAdmin);
            if (lowPrivUsers.Count == 0)
            {
                Logger.Status("No non-admin local users to attribute writable registry keys to.", "info");
                return;
            }

            int count = 0;
            string systemNodeId = graph.NewId("target", "SYSTEM");

            foreach (var svc in services)
            {
                try
                {
                    using var key = Registry.LocalMachine.OpenSubKey(
                        $@"SYSTEM\CurrentControlSet\Services\{svc.Name}",
                        RegistryKeyPermissionCheck.ReadSubTree,
                        RegistryRights.ReadPermissions);
                    if (key == null) continue;

                    byte[] sdBin = key.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner)
                        .GetSecurityDescriptorBinaryForm();
                    if (sdBin == null || sdBin.Length == 0) continue;

                    var desc = new RawSecurityDescriptor(sdBin, 0);
                    foreach (var w in AclHelpers.GetNonAdminRegistryWriters(desc, lowPrivUsers, svc.StartName))
                    {
                        if (AddUserWritableRegistryKey(graph, w.Item1, svc, w.Item2, systemNodeId))
                            count++;
                    }
                }
                catch { }
            }

            Logger.Status($"Found {count} cross-user writable service registry key edge(s).",
                count > 0 ? "finding" : "info");
        }

        private bool AddUserWritableRegistryKey(GraphBuilder graph, LocalAccountHelper.LocalUser user,
            ServiceInfo svc, string via, string systemNodeId)
        {
            string userNodeId = graph.AddNode("user", user.Name, new[] { "PHLocalUser" }, new Dictionary<string, object>
            {
                { "username", user.Name },
                { "sid", user.SID },
                { "is_admin", false },
            });

            string svcNodeId = graph.AddNode("service", svc.Name, new[] { "PHService" }, new Dictionary<string, object>
            {
                { "service_name", svc.Name },
                { "display_name", svc.DisplayName },
                { "start_name", svc.StartName },
                { "binary_path", svc.PathName },
                { "regkey_writable", true }
            });

            if (IsSystemAccount(svc.StartName))
                graph.AddEdge(svcNodeId, systemNodeId, "PHRunsAs",
                    new Dictionary<string, object> { { "run_account", svc.StartName } });

            graph.AddEdge(userNodeId, svcNodeId, "PHCanWriteServiceRegistry", new Dictionary<string, object>
            {
                { "technique", "Set ImagePath value on service registry key" },
                { "granted_via", via },
                { "severity", "HIGH" },
                { "mitre", "T1574.011" }
            });

            // A non-admin can repoint this service's ImagePath => genuine takeover, so
            // its buffered start/stop edges are allowed through in FlushLowServiceEdges.
            _nonAdminExploitableSvcNodeIds.Add(svcNodeId);

            graph.AddFinding("SvcRegKeyCrossUser", "HIGH",
                $"Service '{svc.Name}' registry key is writable by non-admin user '{user.Name}' (via {via})",
                $"As {user.Name}: reg add HKLM\\SYSTEM\\CurrentControlSet\\Services\\{svc.Name} /v ImagePath /t REG_EXPAND_SZ /d \"cmd /c payload\" /f, then (re)start {svc.Name}");
            return true;
        }

        // ── HELPERS ──────────────────────────────────────────────────

        // True if the current user (directly, via a group SID, or via a broad
        // low-priv alias) holds a *takeover-grade* right over the service object.
        // Parses every allow ACE and reuses GetServicePrivEdges so it recognises
        // DC/WD/WO/GA/GW and packed SERVICE_ALL_ACCESS masks — the old regex only
        // matched a fixed WP/DC/WD/CC + {BU,AU,WD,IU} shape and missed most of these.
        private bool CanModifyServiceSddl(string serviceName)
        {
            try
            {
                string sddl = GetServiceSddl(serviceName);
                if (string.IsNullOrEmpty(sddl)) return false;

                string currentSid = "";
                var myGroupSids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                try
                {
                    using var id = WindowsIdentity.GetCurrent();
                    currentSid = id.User?.Value ?? "";
                    if (id.Groups != null)
                        foreach (var g in id.Groups) myGroupSids.Add(g.Value);
                }
                catch { }

                foreach (Match ace in Regex.Matches(sddl, @"\(A;[^;]*;([A-Za-z]*);[^;]*;[^;]*;([^)]+)\)"))
                {
                    string rights = ace.Groups[1].Value;
                    string principal = ace.Groups[2].Value.Trim();
                    if (string.IsNullOrEmpty(rights)) continue;

                    bool high = false;
                    foreach (var pe in GetServicePrivEdges(rights))
                        if (pe.IsHigh) { high = true; break; }
                    if (!high) continue;

                    if (principal.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
                    {
                        if (principal.Equals(currentSid, StringComparison.OrdinalIgnoreCase) ||
                            myGroupSids.Contains(principal))
                            return true;
                    }
                    else if (_broadLowPrivAliases.Contains(principal))
                    {
                        return true;
                    }
                }
                return false;
            }
            catch { return false; }
        }

        private bool IsSystemAccount(string account)
        {
            if (string.IsNullOrEmpty(account)) return false;
            foreach (string sa in _systemAccounts)
                if (account.Equals(sa, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        // Every on-disk binary whose replacement leads to code execution in the
        // service: the ImagePath executable and, for svchost shared services, the
        // Parameters\ServiceDll. Each item is (path, label) where label names what
        // the binary is ("binary" vs "ServiceDll"). De-duplicates case-insensitively.
        private static List<Tuple<string, string>> GetServiceBinaries(ServiceInfo svc)
        {
            var result = new List<Tuple<string, string>>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            string bin = NormalizeNtPath(ExtractBinaryFromPathName(svc.PathName));
            if (!string.IsNullOrEmpty(bin) && File.Exists(bin) && seen.Add(bin))
                result.Add(Tuple.Create(bin, "binary"));

            string dll = NormalizeNtPath(svc.ServiceDll);
            if (!string.IsNullOrEmpty(dll) && File.Exists(dll) && seen.Add(dll))
                result.Add(Tuple.Create(dll, "ServiceDll"));

            return result;
        }

        // Resolve NT / registry-style image paths to a normal Win32 path so
        // File.Exists and the ACL helpers work. Handles the \??\ object prefix,
        // \SystemRoot\ and bare system32\ (both common for kernel drivers), and
        // environment variables.
        internal static string NormalizeNtPath(string p)
        {
            if (string.IsNullOrEmpty(p)) return p;
            p = p.Trim().Trim('"');
            if (p.StartsWith(@"\??\", StringComparison.Ordinal))
                p = p.Substring(4);

            string sysRoot = Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows";
            if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
                p = Path.Combine(sysRoot, p.Substring(@"\SystemRoot\".Length));
            else if (p.StartsWith(@"system32\", StringComparison.OrdinalIgnoreCase))
                p = Path.Combine(sysRoot, p);
            else if (p.StartsWith(@"\system32\", StringComparison.OrdinalIgnoreCase))
                p = Path.Combine(sysRoot, p.Substring(1));

            try { p = Environment.ExpandEnvironmentVariables(p); } catch { }
            return p;
        }

        public static string ExtractBinaryFromPathName(string pathName)
        {
            if (string.IsNullOrEmpty(pathName)) return null;
            var m = Regex.Match(pathName, @"^""([^""]+)""");
            if (m.Success) return m.Groups[1].Value.Trim();
            m = Regex.Match(pathName, @"(\S+\.(?:exe|sys))", RegexOptions.IgnoreCase);
            if (m.Success) return m.Groups[1].Value.Trim();
            return pathName.Split(' ')[0].Trim();
        }

        private List<ServiceInfo> GetAllServices()
        {
            var result = new List<ServiceInfo>();
            try
            {
                using var servicesKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
                if (servicesKey == null) return result;

                foreach (string name in servicesKey.GetSubKeyNames())
                {
                    try
                    {
                        using var key = servicesKey.OpenSubKey(name);
                        if (key == null) continue;

                        // Type: 1=KernelDriver, 2=FSDriver, 16=Win32OwnProcess,
                        // 32=Win32ShareProcess. Keep drivers (writable .sys => privesc/
                        // persistence) and both Win32 kinds; skip 4/8 adapter/recognizer.
                        object typeVal = key.GetValue("Type");
                        int svcType = typeVal is int tv ? tv : 0;
                        if (svcType != 1 && svcType != 2 && svcType != 16 && svcType != 32) continue;
                        bool isDriver = svcType == 1 || svcType == 2;

                        string imagePath = key.GetValue("ImagePath")?.ToString();
                        if (string.IsNullOrEmpty(imagePath)) continue;

                        string objectName = key.GetValue("ObjectName")?.ToString() ?? "LocalSystem";
                        object startVal = key.GetValue("Start");
                        int start = startVal is int s ? s : 99;

                        // For svchost-hosted shared services the ImagePath is just
                        // svchost.exe; the real, replaceable code lives in
                        // Parameters\ServiceDll. Resolve it so the binary-ACL checks
                        // look at the DLL rather than at svchost.exe.
                        string serviceDll = "";
                        try
                        {
                            using var paramsKey = key.OpenSubKey("Parameters");
                            serviceDll = paramsKey?.GetValue("ServiceDll")?.ToString() ?? "";
                            if (!string.IsNullOrEmpty(serviceDll))
                                serviceDll = Environment.ExpandEnvironmentVariables(serviceDll);
                        }
                        catch { }

                        result.Add(new ServiceInfo
                        {
                            Name = name,
                            DisplayName = key.GetValue("DisplayName")?.ToString() ?? name,
                            StartName = objectName,
                            PathName = imagePath,
                            ServiceDll = serviceDll,
                            IsDriver = isDriver,
                            StartMode = start <= 1 ? "Boot" : start == 2 ? "Auto" : start == 3 ? "Demand" : "Disabled",
                            State = "Unknown"
                        });
                    }
                    catch { }
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Failed to enumerate services from registry: {ex.Message}", "warn");
            }
            return result;
        }

        private class ServiceInfo
        {
            public string Name { get; set; } = "";
            public string DisplayName { get; set; } = "";
            public string StartName { get; set; } = "";
            public string PathName { get; set; } = "";
            public string ServiceDll { get; set; } = "";  // Parameters\ServiceDll — real code for svchost shared services
            public bool IsDriver { get; set; }            // kernel / file-system driver (Type 1/2)
            public string StartMode { get; set; } = "";
            public string State { get; set; } = "";
        }
    }
}
