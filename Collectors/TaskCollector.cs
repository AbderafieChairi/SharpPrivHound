using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using Microsoft.Win32;
using Microsoft.Win32.TaskScheduler;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    /// <summary>
    /// Covers check 6 from PrivHound.ps1:
    ///   6. Scheduled Tasks — finds writable binaries/scripts/COM-handlers for
    ///      tasks that run as a privileged principal (SYSTEM, LOCAL/NETWORK
    ///      SERVICE, Administrators, or any local admin account).
    ///
    /// Enumeration strategy (mirrors PEASS-ng PrivilegedScheduledTasks):
    ///   1. COM API via TaskScheduler NuGet (Schedule.Service) — richest data
    ///      including task SDDL, principal, and structured actions.
    ///   2. Fallback: registry TaskCache\Tree + on-disk XML parsing.
    ///   3. Fallback: schtasks.exe /query.
    ///
    /// Privilege-escalation checks ported from PEASS-ng:
    ///   - Writable executable / script referenced by action arguments
    ///   - Missing executable (plantable payload)
    ///   - Parent directory permits file replacement
    ///   - Writable task definition (SDDL FILE_WRITE_DATA)
    ///   - Changeable task permissions (WRITE_DAC)
    ///   - Changeable task ownership (WRITE_OWNER)
    ///   - Unprivileged task owner
    ///   - Unquoted path with spaces
    ///   - Interpreter-aware argument parsing (PowerShell, cmd, wscript,
    ///     python, perl, ruby, java, rundll32)
    /// </summary>
    public class TaskCollector : ICollector
    {
        public string Name => "ScheduledTasks";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        // Safety limits (from PEASS-ng).
        private const int MaxTasks = 2048;
        private const int MaxFindings = 64;
        private const int MaxFolders = 1024;
        private const int MaxTargets = 2048;
        private const int MaxInspectionMs = 15000;
        private const int MaxFolderDepth = 32;
        private const int MaxTargetsPerAction = 16;
        private const int MaxArgumentLength = 8192;

        // Interpreter extension sets for argument parsing.
        private static readonly HashSet<string> PowerShellExts =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".ps1", ".psm1" };
        private static readonly HashSet<string> CmdTargetExts =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".exe", ".com", ".bat", ".cmd" };
        private static readonly HashSet<string> WshExts =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh" };
        private static readonly HashSet<string> HtaExts =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".hta" };
        private static readonly HashSet<string> PythonExts =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".py" };
        private static readonly HashSet<string> PerlExts =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".pl" };
        private static readonly HashSet<string> RubyExts =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".rb" };
        private static readonly HashSet<string> JarExts =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".jar" };
        private static readonly HashSet<string> DllExts =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".dll" };
        private static readonly HashSet<string> PyInlineSwitches =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "-c", "-m", "-" };
        private static readonly HashSet<string> PerlRubyInlineSwitches =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "-e", "-E", "-" };

        // Tracking state for safety limits.
        private int _foldersInspected;
        private int _tasksInspected;
        private int _targetsInspected;
        private int _findingCount;
        private Stopwatch _timer;

        // Local administrator accounts, used to classify a non-SYSTEM task
        // principal as privileged (escalation target) vs. a peer standard user.
        private List<LocalAccountHelper.LocalUser> _adminUsers =
            new List<LocalAccountHelper.LocalUser>();
        // Unprivileged SIDs captured for registry (COM-handler) ACL checks.
        private ISet<string> _unprivSids = new HashSet<string>();

        // Tasks already processed by COM (keyed by normalized path) so the
        // supplementary file scan doesn't duplicate them.
        private readonly HashSet<string> _comProcessedPaths =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Checking scheduled tasks...", "info");
            _foldersInspected = 0;
            _tasksInspected = 0;
            _targetsInspected = 0;
            _findingCount = 0;
            _comProcessedPaths.Clear();
            _timer = Stopwatch.StartNew();

            var unprivSids = AclHelpers.BuildUnprivilegedSids();
            _unprivSids = unprivSids;
            var allUsers = LocalAccountHelper.GetLocalUsers();
            var lowPrivUsers = allUsers.FindAll(u => !u.IsAdmin);
            _adminUsers = allUsers.FindAll(u => u.IsAdmin);
            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemNodeId = graph.NewId("target", "SYSTEM");

            string tasksDir = Path.Combine(
                Environment.GetEnvironmentVariable("WINDIR") ?? @"C:\Windows",
                "System32", "Tasks");

            // ── Phase 1: COM API via TaskScheduler NuGet ──────────────────
            bool comSucceeded = false;
            try
            {
                using (var root = TaskService.Instance.GetFolder(@"\"))
                {
                    comSucceeded = true;
                    Logger.Status("Enumerating tasks via COM API...", "info");
                    ProcessComFolder(root, 0, unprivSids, lowPrivUsers,
                        currentUserId, systemNodeId, graph);
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"COM API unavailable ({ex.Message}), falling back to file-based enumeration", "info");
            }

            // ── Phase 2: supplementary file scan ──────────────────────────
            // The COM API only returns tasks the current user can enumerate
            // through the Task Scheduler's own SDDL. Tasks with restrictive
            // COM SDDL but readable file ACLs are invisible to COM.
            // The registry TaskCache is also admin-only. Scan the on-disk
            // task XML files directly (Users group has RX on the Tasks dir).
            if (comSucceeded)
            {
                int fileSuppCount = 0;
                try
                {
                    var diskTasks = new List<(string taskName, string exe, string args, string runAs, string taskFile)>();
                    // ComHandler tasks have no Exec Command, so ParseTaskFile skips
                    // them; collect them separately (taskName, clsid, runAs, file).
                    var diskComTasks = new List<(string taskName, Guid clsid, string runAs, string taskFile)>();
                    foreach (string file in SafeEnumerateFiles(tasksDir))
                    {
                        string rel = file.Substring(tasksDir.Length).TrimStart('\\', '/');
                        string normalized = "\\" + rel.Replace('/', '\\');
                        if (_comProcessedPaths.Contains(normalized)) continue;
                        ParseTaskFile(file, rel, diskTasks);

                        var handlers = new List<Guid>();
                        try { ReadComHandlersFromTaskFile(file, handlers); } catch { }
                        if (handlers.Count > 0)
                        {
                            string comRunAs = null;
                            try { comRunAs = ReadPrincipalFromTaskFile(file); } catch { }
                            foreach (Guid g in handlers)
                                diskComTasks.Add((rel, g, comRunAs, file));
                        }
                    }

                    int newTasks = diskTasks.Count + diskComTasks.Count;
                    if (newTasks > 0)
                        Logger.Status($"Supplementary file scan: {newTasks} action(s) from tasks not seen by COM", "info");

                    foreach (var (taskName, exe, args, runAs, tf) in diskTasks)
                    {
                        if (LimitReached()) break;
                        if (!IsPrivilegedRunAs(runAs)) continue;
                        _tasksInspected++;
                        fileSuppCount++;
                        ProcessTaskTargets("\\" + taskName.TrimStart('\\'), exe, args, null,
                            runAs, tf, unprivSids, lowPrivUsers,
                            currentUserId, systemNodeId, graph);
                    }

                    foreach (var (taskName, clsid, runAs, tf) in diskComTasks)
                    {
                        if (LimitReached()) break;
                        if (!IsPrivilegedRunAs(runAs)) continue;
                        _tasksInspected++;
                        fileSuppCount++;
                        ProcessComHandlerTarget("\\" + taskName.TrimStart('\\'), clsid, runAs, tf,
                            unprivSids, lowPrivUsers, currentUserId, systemNodeId, graph);
                    }
                }
                catch (Exception ex)
                {
                    Logger.Status($"Supplementary file scan error: {ex.Message}", "info");
                }
                if (fileSuppCount > 0)
                    Logger.Status($"Supplementary scan found {fileSuppCount} additional privileged task(s)", "info");
            }
            else
            {
                // ── Full file-based fallback (COM unavailable) ────────────
                Logger.Status("Enumerating tasks via registry + XML...", "info");

                var tasks = new List<(string taskName, string exe, string args, string runAs, string taskFile)>();
                var relPaths = EnumerateTaskPathsFromRegistry();
                foreach (string rel in relPaths)
                    ParseTaskFile(Path.Combine(tasksDir, rel), rel, tasks);

                if (tasks.Count == 0) tasks = EnumerateTasksFromDir(tasksDir);
                if (tasks.Count == 0)
                {
                    string xml = RunSchtasks("/query /XML");
                    if (!string.IsNullOrEmpty(xml))
                        foreach (var t in ParseTasksFromXml(xml))
                            tasks.Add((t.taskName, t.exe, t.args, t.runAs,
                                Path.Combine(tasksDir, t.taskName.Replace('/', '\\'))));
                }

                Logger.Status($"Enumerated {tasks.Count} task action(s) from disk", "info");

                foreach (var (taskName, exe, args, runAs, taskFile) in tasks)
                {
                    if (LimitReached()) break;
                    if (!IsPrivilegedRunAs(runAs)) continue;

                    ProcessTaskTargets(taskName, exe, args, null, runAs, taskFile,
                        unprivSids, lowPrivUsers, currentUserId, systemNodeId, graph);
                }
            }

            _timer.Stop();
            Logger.Status($"Found {_findingCount} task privilege finding(s) " +
                          $"({_tasksInspected} tasks, {_targetsInspected} targets inspected in {_timer.ElapsedMilliseconds}ms)",
                _findingCount > 0 ? "finding" : "info");
        }

        // ── COM-based recursive folder walk ─────────────────────────────────

        private void ProcessComFolder(
            TaskFolder folder, int depth, ISet<string> unprivSids,
            List<LocalAccountHelper.LocalUser> lowPrivUsers,
            string currentUserId, string systemNodeId, GraphBuilder graph)
        {
            if (folder == null || depth > MaxFolderDepth || LimitReached()) return;
            if (_foldersInspected >= MaxFolders) return;
            _foldersInspected++;

            try
            {
                using (var tasks = folder.GetTasks())
                {
                    foreach (Microsoft.Win32.TaskScheduler.Task task in tasks)
                    {
                        using (task)
                        {
                            if (LimitReached()) return;
                            if (_tasksInspected >= MaxTasks) return;
                            _tasksInspected++;
                            ProcessComTask(task, unprivSids, lowPrivUsers,
                                currentUserId, systemNodeId, graph);
                        }
                    }
                }
            }
            catch { }

            try
            {
                using (var subs = folder.SubFolders)
                {
                    foreach (TaskFolder sub in subs)
                    {
                        using (sub)
                        {
                            ProcessComFolder(sub, depth + 1, unprivSids, lowPrivUsers,
                                currentUserId, systemNodeId, graph);
                        }
                        if (LimitReached()) return;
                    }
                }
            }
            catch { }
        }

        private void ProcessComTask(
            Microsoft.Win32.TaskScheduler.Task task, ISet<string> unprivSids,
            List<LocalAccountHelper.LocalUser> lowPrivUsers,
            string currentUserId, string systemNodeId, GraphBuilder graph)
        {
            if (task == null) return;

            string taskPath = null;
            string principalName = null;
            bool actionsProcessed = false;

            try { taskPath = task.Path; }
            catch { return; }

            _comProcessedPaths.Add(taskPath);

            try { if (!task.Enabled) return; }
            catch { }

            string tasksDir = Path.Combine(
                Environment.GetEnvironmentVariable("WINDIR") ?? @"C:\Windows",
                "System32", "Tasks");
            string taskFile = Path.Combine(tasksDir,
                taskPath.TrimStart('\\').Replace('/', '\\'));

            // Try the full COM path in ONE using scope to avoid RCW disposal issues.
            try
            {
                using (var def = task.Definition)
                {
                    using (var principal = def.Principal)
                    {
                        principalName = principal.UserId;
                        if (string.IsNullOrWhiteSpace(principalName))
                            principalName = principal.Account;
                    }

                    if (!IsPrivilegedRunAs(principalName)) return;

                    // SDDL check on the task scheduler object.
                    ProcessComTaskSddl(task, taskPath, principalName, unprivSids,
                        currentUserId, systemNodeId, graph);

                    // Iterate exec actions within the same Definition scope.
                    using (var actions = def.Actions)
                    {
                        foreach (Microsoft.Win32.TaskScheduler.Action action in actions)
                        {
                            if (LimitReached()) return;
                            using (action)
                            {
                                var exec = action as ExecAction;
                                if (exec != null)
                                {
                                    string exe = ExpandAndTrim(exec.Path);
                                    string args = ExpandAndTrim(exec.Arguments);
                                    string workDir = ExpandAndTrim(exec.WorkingDirectory);
                                    ProcessTaskTargets(taskPath, exe, args, workDir,
                                        principalName, taskFile, unprivSids, lowPrivUsers,
                                        currentUserId, systemNodeId, graph);
                                    actionsProcessed = true;
                                    continue;
                                }

                                var com = action as ComHandlerAction;
                                if (com != null)
                                {
                                    ProcessComHandlerTarget(taskPath, com.ClassId, principalName,
                                        taskFile, unprivSids, lowPrivUsers,
                                        currentUserId, systemNodeId, graph);
                                    actionsProcessed = true;
                                }
                            }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
            }

            // Fall back to on-disk task XML if COM path failed.
            if (!actionsProcessed)
            {
                // Read the principal from the task XML if COM couldn't.
                if (string.IsNullOrWhiteSpace(principalName))
                {
                    try { principalName = ReadPrincipalFromTaskFile(taskFile); }
                    catch { }
                }
                if (!IsPrivilegedRunAs(principalName)) return;

                // SDDL check (may have been skipped if COM failed before it).
                ProcessComTaskSddl(task, taskPath, principalName, unprivSids,
                    currentUserId, systemNodeId, graph);

                // Parse actions from the on-disk XML.
                var fileActions = new List<(string exe, string args)>();
                try { ReadActionsFromTaskFile(taskFile, fileActions); }
                catch { }

                foreach (var (exe, args) in fileActions)
                {
                    if (LimitReached()) return;
                    ProcessTaskTargets(taskPath, exe, args, null,
                        principalName, taskFile, unprivSids, lowPrivUsers,
                        currentUserId, systemNodeId, graph);
                }

                // COM-handler actions from the on-disk XML (COM path couldn't read them).
                var fileComHandlers = new List<Guid>();
                try { ReadComHandlersFromTaskFile(taskFile, fileComHandlers); }
                catch { }
                foreach (Guid clsid in fileComHandlers)
                {
                    if (LimitReached()) return;
                    ProcessComHandlerTarget(taskPath, clsid, principalName, taskFile,
                        unprivSids, lowPrivUsers, currentUserId, systemNodeId, graph);
                }

                // Even with no actions, check the task file writability.
                if (fileActions.Count == 0 && fileComHandlers.Count == 0)
                {
                    ProcessTaskFileWritability(taskPath, principalName, taskFile,
                        lowPrivUsers, systemNodeId, graph);
                }
            }
        }

        /// <summary>
        /// Read the principal (RunAs user) from the on-disk task XML file.
        /// </summary>
        private static string ReadPrincipalFromTaskFile(string taskFile)
        {
            if (!File.Exists(taskFile)) return null;
            var doc = new XmlDocument();
            using (var fs = File.OpenRead(taskFile)) doc.Load(fs);

            var ns = new XmlNamespaceManager(doc.NameTable);
            ns.AddNamespace("t", "http://schemas.microsoft.com/windows/2004/02/mit/task");

            return doc.SelectSingleNode("//t:Principals/t:Principal/t:UserId", ns)?.InnerText?.Trim()
                ?? doc.SelectSingleNode("//Principals/Principal/UserId")?.InnerText?.Trim();
        }

        /// <summary>
        /// Read exec actions (Command + Arguments) from the on-disk task XML file.
        /// </summary>
        private static void ReadActionsFromTaskFile(string taskFile,
            List<(string exe, string args)> results)
        {
            if (!File.Exists(taskFile)) return;
            var doc = new XmlDocument();
            using (var fs = File.OpenRead(taskFile)) doc.Load(fs);

            var ns = new XmlNamespaceManager(doc.NameTable);
            ns.AddNamespace("t", "http://schemas.microsoft.com/windows/2004/02/mit/task");

            var cmds = doc.SelectNodes("//t:Actions/t:Exec/t:Command", ns);
            if (cmds == null || cmds.Count == 0) cmds = doc.SelectNodes("//Actions/Exec/Command");
            if (cmds == null) return;

            var argNodes = doc.SelectNodes("//t:Actions/t:Exec/t:Arguments", ns);
            if (argNodes == null || argNodes.Count == 0)
                argNodes = doc.SelectNodes("//Actions/Exec/Arguments");

            for (int i = 0; i < cmds.Count; i++)
            {
                string exe = cmds[i]?.InnerText?.Trim().Trim('"', ' ') ?? "";
                string args = (argNodes != null && i < argNodes.Count)
                    ? argNodes[i]?.InnerText?.Trim() ?? "" : "";
                if (!string.IsNullOrEmpty(exe))
                    results.Add((Environment.ExpandEnvironmentVariables(exe),
                        Environment.ExpandEnvironmentVariables(args)));
            }
        }

        /// <summary>
        /// Standalone task-file writability check (runs when we couldn't read
        /// the task's actions at all but can still check the definition file).
        /// </summary>
        private void ProcessTaskFileWritability(
            string taskName, string runAs, string taskFile,
            List<LocalAccountHelper.LocalUser> lowPrivUsers,
            string systemNodeId, GraphBuilder graph)
        {
            if (string.IsNullOrEmpty(taskFile) || !File.Exists(taskFile)) return;

            var cfgKinds = AclHelpers.GetNonAdminWriteKinds(taskFile, lowPrivUsers, runAs);
            foreach (var w in cfgKinds)
            {
                var user = w.Item1; var via = w.Item2; var kind = w.Item3;
                string uid = AddLocalUserNode(graph, user);
                string nid = EnsureTaskNode(graph, taskName, "", runAs, taskFile, systemNodeId);

                var props = new Func<Dictionary<string, object>>(() => new Dictionary<string, object>
                {
                    { "task_file", taskFile }, { "granted_via", via },
                    { "severity", "HIGH" }, { "mitre", "T1053.005" }
                });

                if ((kind & FileWriteKind.Content) != 0)
                {
                    graph.AddEdge(uid, nid, "PHCanChangeTaskRunAs", props());
                    graph.AddEdge(uid, nid, "PHCanChangeTaskActions", props());
                    graph.AddEdge(uid, nid, "PHCanChangeTaskSettings", props());
                    graph.AddFinding("TaskConfCrossUser", "HIGH",
                        $"Task '{taskName}' definition '{taskFile}' is writable by non-admin user '{user.Name}' (via {via})",
                        $"As {user.Name}: rewrite the task (RunAs/Actions/Settings); task runs as {runAs}.");
                    _findingCount++;
                }
                if ((kind & FileWriteKind.Dacl) != 0)
                {
                    graph.AddEdge(uid, nid, "PHCanChangeTaskACL", props());
                    graph.AddFinding("TaskAclCrossUser", "HIGH",
                        $"Task '{taskName}' ACL is changeable by non-admin user '{user.Name}' (via {via})",
                        $"As {user.Name}: grant yourself write on {taskFile}, then rewrite the task.");
                    _findingCount++;
                }
                if ((kind & FileWriteKind.Owner) != 0)
                {
                    graph.AddEdge(uid, nid, "PHCanTakeTaskOwnership", props());
                    graph.AddFinding("TaskOwnerCrossUser", "HIGH",
                        $"Task '{taskName}' ownership can be taken by non-admin user '{user.Name}' (via {via})",
                        $"As {user.Name}: take ownership of {taskFile}, rewrite the task action.");
                    _findingCount++;
                }
            }
        }

        /// <summary>
        /// Checks the task scheduler object's SDDL for control vectors.
        /// </summary>
        private void ProcessComTaskSddl(
            Microsoft.Win32.TaskScheduler.Task task, string taskPath,
            string principalName, ISet<string> unprivSids,
            string currentUserId, string systemNodeId, GraphBuilder graph)
        {
            try
            {
                string sddl = task.GetSecurityDescriptorSddlForm(
                    SecurityInfos.Owner | SecurityInfos.DiscretionaryAcl);
                if (string.IsNullOrWhiteSpace(sddl)) return;

                string reason = AclHelpers.FindTaskControlReason(
                    new RawSecurityDescriptor(sddl), unprivSids);
                if (string.IsNullOrEmpty(reason)) return;

                string nid = EnsureTaskNode(graph, taskPath, null, principalName,
                    null, systemNodeId);

                string edgeType;
                string severity = "HIGH";
                if (reason.Contains("writable"))
                {
                    edgeType = "PHCanChangeTaskDefinition";
                }
                else if (reason.Contains("permissions"))
                {
                    edgeType = "PHCanChangeTaskACL";
                }
                else if (reason.Contains("ownership") || reason.Contains("owned by"))
                {
                    edgeType = "PHCanTakeTaskOwnership";
                }
                else
                {
                    edgeType = "PHCanControlTask";
                }

                graph.AddEdge(currentUserId, nid, edgeType, new Dictionary<string, object>
                {
                    { "reason", reason }, { "mitre", "T1053.005" }, { "severity", severity }
                });
                graph.AddFinding("TaskSddl", severity,
                    $"Task '{taskPath}' SDDL: {reason}",
                    $"Modify the SYSTEM task definition/permissions to execute arbitrary code.");
                _findingCount++;
            }
            catch { }
        }

        // ── Shared target processing (used by both COM and file-based paths) ─

        private void ProcessTaskTargets(
            string taskName, string exe, string args, string workDir,
            string runAs, string taskFile, ISet<string> unprivSids,
            List<LocalAccountHelper.LocalUser> lowPrivUsers,
            string currentUserId, string systemNodeId, GraphBuilder graph)
        {
            if (string.IsNullOrEmpty(exe)) return;

            // Task-definition ACL attribution must not depend on whether another
            // target in this task is writable.
            if (!string.IsNullOrEmpty(taskFile) && File.Exists(taskFile))
            {
                var cfgKinds = AclHelpers.GetNonAdminWriteKinds(taskFile, lowPrivUsers, runAs);
                foreach (var w in cfgKinds)
                {
                    var user = w.Item1; var via = w.Item2; var kind = w.Item3;
                    string uid = AddLocalUserNode(graph, user);
                    string nid = EnsureTaskNode(graph, taskName, exe, runAs, taskFile, systemNodeId);

                    var props = new Func<Dictionary<string, object>>(() => new Dictionary<string, object>
                    {
                        { "task_file", taskFile }, { "granted_via", via },
                        { "severity", "HIGH" }, { "mitre", "T1053.005" }
                    });

                    if ((kind & FileWriteKind.Content) != 0)
                    {
                        graph.AddEdge(uid, nid, "PHCanChangeTaskRunAs", props());
                        graph.AddEdge(uid, nid, "PHCanChangeTaskActions", props());
                        graph.AddEdge(uid, nid, "PHCanChangeTaskSettings", props());
                        graph.AddFinding("TaskConfCrossUser", "HIGH",
                            $"Task '{taskName}' definition '{taskFile}' is writable by non-admin user '{user.Name}' (via {via})",
                            $"As {user.Name}: rewrite the task (RunAs/Actions/Settings); task runs as {runAs}.");
                        _findingCount++;
                    }
                    if ((kind & FileWriteKind.Dacl) != 0)
                    {
                        graph.AddEdge(uid, nid, "PHCanChangeTaskACL", props());
                        graph.AddFinding("TaskAclCrossUser", "HIGH",
                            $"Task '{taskName}' ACL is changeable by non-admin user '{user.Name}' (via {via})",
                            $"As {user.Name}: grant yourself write on {taskFile}, then rewrite the task.");
                        _findingCount++;
                    }
                    if ((kind & FileWriteKind.Owner) != 0)
                    {
                        graph.AddEdge(uid, nid, "PHCanTakeTaskOwnership", props());
                        graph.AddFinding("TaskOwnerCrossUser", "HIGH",
                            $"Task '{taskName}' ownership can be taken by non-admin user '{user.Name}' (via {via})",
                            $"As {user.Name}: take ownership of {taskFile}, rewrite the task action.");
                        _findingCount++;
                    }
                }
            }

            // Build the set of all target paths to check.
            var targets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            // The main executable.
            string resolvedExe = ResolveActionPath(exe, workDir);
            if (!string.IsNullOrEmpty(resolvedExe))
                targets.Add(resolvedExe);

            // Referenced scripts/files from arguments (PEASS-ng argument parsing).
            foreach (string refPath in ExtractReferencedFilePaths(exe, args, workDir))
            {
                if (targets.Count >= MaxTargetsPerAction) break;
                targets.Add(refPath);
            }

            // ── Check each target for writability ──────────────────────────
            foreach (string target in targets)
            {
                if (LimitReached()) break;
                _targetsInspected++;

                // PEASS-ng raw-SD analysis. writeReason is non-empty only when an
                // UNPRIVILEGED principal (the scanning user when it is not an admin,
                // or a broad low-priv group) can write the target. We deliberately
                // do NOT use the token-based TestWritableAcl here: on a filtered
                // admin token it counts deny-only / Administrators group ACEs and
                // flags every System32 binary as writable (false positives).
                string writeReason = AclHelpers.GetWritableTargetReason(target, unprivSids);
                // Cross-user writability applies to every target (binary and
                // referenced scripts alike), not just the main executable.
                var targetWriters = AclHelpers.GetNonAdminWriters(target, lowPrivUsers, runAs);

                if (string.IsNullOrEmpty(writeReason) && targetWriters.Count == 0)
                    continue;

                string nid = EnsureTaskNode(graph, taskName, exe, runAs, taskFile, systemNodeId);
                string reason = writeReason ?? "current user can write file";

                if (target == resolvedExe)
                {
                    // Writable main executable (unprivileged / current user).
                    if (!string.IsNullOrEmpty(writeReason))
                    {
                        graph.AddEdge(currentUserId, nid, "PHCanWriteTaskBinary",
                            new Dictionary<string, object>
                            {
                                { "binary", target }, { "reason", reason }, { "mitre", "T1053.005" }
                            });
                        graph.AddFinding("Task", "HIGH",
                            $"Writable task binary '{taskName}': {target} ({reason})",
                            $"Replace {target} with payload. Task runs as {runAs}.");
                        Logger.Status($"Writable task binary: {taskName} -> {target}", "finding");
                        _findingCount++;
                    }

                    // Cross-user binary writability check.
                    foreach (var w in targetWriters)
                    {
                        string uid = AddLocalUserNode(graph, w.Item1);
                        graph.AddEdge(uid, nid, "PHCanWriteTaskBinary", new Dictionary<string, object>
                        {
                            { "binary", target }, { "granted_via", w.Item2 },
                            { "severity", "HIGH" }, { "mitre", "T1053.005" }
                        });
                        graph.AddFinding("TaskBinCrossUser", "HIGH",
                            $"Task '{taskName}' binary '{target}' is writable by non-admin user '{w.Item1.Name}' (via {w.Item2})",
                            $"As {w.Item1.Name}: replace {target}; task runs as {runAs}.");
                        _findingCount++;
                    }
                }
                else
                {
                    // Writable referenced script/file (current user).
                    if (!string.IsNullOrEmpty(writeReason))
                    {
                        graph.AddEdge(currentUserId, nid, "PHCanWriteTaskScript",
                            new Dictionary<string, object>
                            {
                                { "script", target }, { "reason", reason }, { "mitre", "T1053.005" }
                            });
                        graph.AddFinding("TaskScript", "HIGH",
                            $"Writable task script '{taskName}': {target} ({reason})",
                            $"Replace/modify {target}. Task runs as {runAs} and invokes this script.");
                        Logger.Status($"Writable task script: {taskName} -> {target}", "finding");
                        _findingCount++;
                    }

                    // Cross-user script writability check.
                    foreach (var w in targetWriters)
                    {
                        string uid = AddLocalUserNode(graph, w.Item1);
                        graph.AddEdge(uid, nid, "PHCanWriteTaskScript", new Dictionary<string, object>
                        {
                            { "script", target }, { "granted_via", w.Item2 },
                            { "severity", "HIGH" }, { "mitre", "T1053.005" }
                        });
                        graph.AddFinding("TaskScriptCrossUser", "HIGH",
                            $"Task '{taskName}' script '{target}' is writable by non-admin user '{w.Item1.Name}' (via {w.Item2})",
                            $"As {w.Item1.Name}: replace/modify {target}; task runs as {runAs} and invokes it.");
                        _findingCount++;
                    }
                }
            }

            // ── Missing executable (plantable payload) ─────────────────────
            if (!string.IsNullOrEmpty(resolvedExe) && !File.Exists(resolvedExe))
            {
                string parentDir = Path.GetDirectoryName(resolvedExe);
                if (!string.IsNullOrEmpty(parentDir) && Directory.Exists(parentDir))
                {
                    string plantReason = AclHelpers.GetWritableTargetReason(resolvedExe, unprivSids);
                    if (!string.IsNullOrEmpty(plantReason))
                    {
                        string nid = EnsureTaskNode(graph, taskName, exe, runAs, taskFile, systemNodeId);
                        graph.AddEdge(currentUserId, nid, "PHCanPlantTaskBinary",
                            new Dictionary<string, object>
                            {
                                { "binary", resolvedExe }, { "reason", plantReason }, { "mitre", "T1053.005" }
                            });
                        graph.AddFinding("TaskMissingExe", "HIGH",
                            $"Task '{taskName}' executable missing: {resolvedExe} ({plantReason})",
                            $"Plant a payload at {resolvedExe}. Task runs as {runAs}.");
                        Logger.Status($"Plantable task binary: {taskName} -> {resolvedExe}", "finding");
                        _findingCount++;
                    }
                }
            }

            // ── Unquoted path with spaces ──────────────────────────────────
            if (!string.IsNullOrEmpty(exe) && !exe.StartsWith("\"") && exe.Contains(" "))
            {
                string nid = EnsureTaskNode(graph, taskName, exe, runAs, taskFile, systemNodeId);
                graph.AddEdge(currentUserId, nid, "PHUnquotedTaskPath",
                    new Dictionary<string, object>
                    {
                        { "path", exe }, { "mitre", "T1574.009" }
                    });
                graph.AddFinding("TaskUnquotedPath", "MEDIUM",
                    $"Task '{taskName}' has unquoted path with spaces: {exe}",
                    $"Place executable at an intermediate path segment. Task runs as {runAs}.");
                Logger.Status($"Unquoted task path: {taskName} -> {exe}", "finding");
                _findingCount++;
            }

        }

        // ── Interpreter-aware argument parsing (from PEASS-ng) ──────────────

        internal static List<string> ExtractReferencedFilePaths(
            string executable, string arguments, string workingDirectory)
        {
            var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string expandedArgs = ExpandAndTrim(arguments);
            string expandedWorkDir = ExpandAndTrim(workingDirectory);
            if (string.IsNullOrEmpty(expandedArgs)) return new List<string>();
            if (expandedArgs.Length > MaxArgumentLength)
                expandedArgs = expandedArgs.Substring(0, MaxArgumentLength);

            var tokens = new List<string>(TokenizeArguments(expandedArgs));
            string execName = GetFileName(executable).ToLowerInvariant();

            if (execName == "powershell.exe" || execName == "powershell" ||
                execName == "pwsh.exe" || execName == "pwsh")
            {
                AddSwitchValue(tokens, new[] { "-file", "-f" }, PowerShellExts, expandedWorkDir, paths);
            }
            else if (execName == "cmd.exe" || execName == "cmd")
            {
                AddCommandShellTarget(tokens, expandedWorkDir, paths);
            }
            else if (execName == "wscript.exe" || execName == "wscript" ||
                     execName == "cscript.exe" || execName == "cscript")
            {
                AddFirstPositional(tokens, WshExts, expandedWorkDir, paths, null);
            }
            else if (execName == "mshta.exe" || execName == "mshta")
            {
                AddFirstPositional(tokens, HtaExts, expandedWorkDir, paths, null);
            }
            else if (execName == "python.exe" || execName == "python" ||
                     execName == "pythonw.exe" || execName == "pythonw" ||
                     Regex.IsMatch(execName, @"^python\d+(?:\.\d+)?(?:w)?(?:\.exe)?$",
                         RegexOptions.CultureInvariant))
            {
                AddFirstPositional(tokens, PythonExts, expandedWorkDir, paths, PyInlineSwitches);
            }
            else if (execName == "perl.exe" || execName == "perl")
            {
                AddFirstPositional(tokens, PerlExts, expandedWorkDir, paths, PerlRubyInlineSwitches);
            }
            else if (execName == "ruby.exe" || execName == "ruby")
            {
                AddFirstPositional(tokens, RubyExts, expandedWorkDir, paths, PerlRubyInlineSwitches);
            }
            else if (execName == "java.exe" || execName == "java" ||
                     execName == "javaw.exe" || execName == "javaw")
            {
                AddSwitchValue(tokens, new[] { "-jar" }, JarExts, expandedWorkDir, paths);
            }
            else if (execName == "rundll32.exe" || execName == "rundll32" ||
                     execName == "regsvr32.exe" || execName == "regsvr32")
            {
                AddFirstPositional(tokens, DllExts, expandedWorkDir, paths, null);
            }

            return new List<string>(paths);
        }

        private static void AddSwitchValue(
            IList<string> tokens, string[] switchNames,
            ISet<string> allowedExts, string workDir, ISet<string> paths)
        {
            var switches = new HashSet<string>(switchNames, StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < tokens.Count; i++)
            {
                string tok = tokens[i];
                if (switches.Contains(tok) && i + 1 < tokens.Count)
                {
                    AddCandidate(tokens[i + 1], allowedExts, workDir, paths);
                    return;
                }
                foreach (string sw in switches)
                {
                    string prefix = sw + ":";
                    if (tok.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    {
                        AddCandidate(tok.Substring(prefix.Length), allowedExts, workDir, paths);
                        return;
                    }
                }
            }
        }

        private static void AddCommandShellTarget(
            IList<string> tokens, string workDir, ISet<string> paths)
        {
            for (int i = 0; i + 1 < tokens.Count; i++)
            {
                if (!tokens[i].Equals("/c", StringComparison.OrdinalIgnoreCase) &&
                    !tokens[i].Equals("/k", StringComparison.OrdinalIgnoreCase))
                    continue;

                int ci = i + 1;
                if (tokens[ci].Equals("call", StringComparison.OrdinalIgnoreCase) && ci + 1 < tokens.Count)
                    ci++;

                AddCandidate(tokens[ci].TrimStart('&'), CmdTargetExts, workDir, paths);
                return;
            }
        }

        private static void AddFirstPositional(
            IEnumerable<string> tokens, ISet<string> allowedExts,
            string workDir, ISet<string> paths, ISet<string> terminatingSwitches)
        {
            foreach (string tok in tokens)
            {
                if (terminatingSwitches != null && terminatingSwitches.Contains(tok)) return;
                if (tok.StartsWith("-", StringComparison.Ordinal) ||
                    tok.StartsWith("/", StringComparison.Ordinal))
                    continue;
                AddCandidate(tok.Split(',')[0], allowedExts, workDir, paths);
                return;
            }
        }

        private static void AddCandidate(
            string value, ISet<string> allowedExts, string workDir, ISet<string> paths)
        {
            string candidate = CleanPath(value);
            if (string.IsNullOrEmpty(candidate)) return;
            try
            {
                if (!allowedExts.Contains(Path.GetExtension(candidate))) return;
            }
            catch { return; }

            if (IsLocalAbsolutePath(candidate))
            {
                paths.Add(candidate);
                return;
            }

            if (!IsLocalAbsolutePath(workDir)) return;
            try { paths.Add(Path.GetFullPath(Path.Combine(workDir, candidate))); }
            catch { }
        }

        private static IEnumerable<string> TokenizeArguments(string arguments)
        {
            var tokens = new List<string>();
            var current = new StringBuilder();
            char quote = '\0';
            foreach (char c in arguments)
            {
                if ((c == '"' || c == '\'') && (quote == '\0' || quote == c))
                {
                    quote = quote == '\0' ? c : '\0';
                    continue;
                }
                if (char.IsWhiteSpace(c) && quote == '\0')
                {
                    if (current.Length > 0)
                    {
                        tokens.Add(current.ToString());
                        current.Clear();
                        if (tokens.Count >= 128) return tokens;
                    }
                }
                else
                {
                    current.Append(c);
                }
            }
            if (current.Length > 0 && tokens.Count < 128)
                tokens.Add(current.ToString());
            return tokens;
        }

        internal static string ResolveActionPath(string executable, string workingDirectory)
        {
            if (string.IsNullOrEmpty(executable)) return null;
            string candidate = CleanPath(executable);
            if (IsLocalAbsolutePath(candidate)) return candidate;
            if (!IsLocalAbsolutePath(workingDirectory)) return null;
            try { return Path.GetFullPath(Path.Combine(workingDirectory, candidate)); }
            catch { return null; }
        }

        // ── Helpers ─────────────────────────────────────────────────────────

        internal static bool IsLocalSystemPrincipal(string principal)
        {
            if (string.IsNullOrWhiteSpace(principal)) return false;
            string n = principal.Trim().Replace('/', '\\');
            if (n.Equals("S-1-5-18", StringComparison.OrdinalIgnoreCase) ||
                n.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase) ||
                n.Equals("LocalSystem", StringComparison.OrdinalIgnoreCase) ||
                n.Equals(@"NT AUTHORITY\SYSTEM", StringComparison.OrdinalIgnoreCase))
                return true;

            // Handle localized account names (e.g. French "AUTORITE NT\Système").
            try
            {
                var sid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                var ntAccount = new NTAccount(n);
                var resolved = (SecurityIdentifier)ntAccount.Translate(typeof(SecurityIdentifier));
                return resolved.Equals(sid);
            }
            catch { return false; }
        }

        // ── Privileged-principal classification (escalation targets) ─────────

        private bool IsPrivilegedRunAs(string principal)
            => IsPrivilegedPrincipal(principal, _adminUsers);

        /// <summary>
        /// True when a task principal is a privilege-escalation target: SYSTEM,
        /// LOCAL SERVICE, NETWORK SERVICE, the Administrators group, or any local
        /// administrator account. A task running as a peer standard user is not
        /// (no escalation), so those are skipped.
        /// </summary>
        internal static bool IsPrivilegedPrincipal(
            string principal, List<LocalAccountHelper.LocalUser> adminUsers)
        {
            if (string.IsNullOrWhiteSpace(principal)) return false;
            if (IsLocalSystemPrincipal(principal)) return true;

            string n = principal.Trim().Replace('/', '\\');
            string leaf = n;
            int slash = n.LastIndexOf('\\');
            if (slash >= 0) leaf = n.Substring(slash + 1);

            // Well-known privileged service / group SIDs and names.
            if (n.Equals("S-1-5-19", StringComparison.OrdinalIgnoreCase) ||   // LOCAL SERVICE
                n.Equals("S-1-5-20", StringComparison.OrdinalIgnoreCase) ||   // NETWORK SERVICE
                n.Equals("S-1-5-32-544", StringComparison.OrdinalIgnoreCase)) // Administrators
                return true;
            if (leaf.Equals("LocalService", StringComparison.OrdinalIgnoreCase) ||
                leaf.Equals("NetworkService", StringComparison.OrdinalIgnoreCase) ||
                leaf.Equals("Administrators", StringComparison.OrdinalIgnoreCase) ||
                leaf.Equals("Administrator", StringComparison.OrdinalIgnoreCase))
                return true;

            // Known local administrator accounts (by SID or by name).
            if (adminUsers != null)
            {
                foreach (var u in adminUsers)
                {
                    if (!string.IsNullOrEmpty(u.SID) &&
                        n.Equals(u.SID, StringComparison.OrdinalIgnoreCase)) return true;
                    if (!string.IsNullOrEmpty(u.Name) &&
                        leaf.Equals(u.Name, StringComparison.OrdinalIgnoreCase)) return true;
                }
            }

            // Last resort: translate the principal to a SID and test for admin /
            // high-integrity well-known SIDs.
            try
            {
                var sid = (SecurityIdentifier)new NTAccount(n).Translate(typeof(SecurityIdentifier));
                string sv = sid.Value;
                if (sv.Equals("S-1-5-18", StringComparison.OrdinalIgnoreCase) ||
                    sv.Equals("S-1-5-19", StringComparison.OrdinalIgnoreCase) ||
                    sv.Equals("S-1-5-20", StringComparison.OrdinalIgnoreCase) ||
                    sv.Equals("S-1-5-32-544", StringComparison.OrdinalIgnoreCase))
                    return true;
                if (adminUsers != null)
                    foreach (var u in adminUsers)
                        if (!string.IsNullOrEmpty(u.SID) &&
                            sv.Equals(u.SID, StringComparison.OrdinalIgnoreCase)) return true;
            }
            catch { }

            return false;
        }

        // ── RunAs target node resolution ─────────────────────────────────────

        private readonly HashSet<string> _createdRunAsNodes = new HashSet<string>();

        /// <summary>
        /// Returns the graph node a task "runs as". SYSTEM-class principals map to
        /// the shared SYSTEM target node; any other privileged principal (an admin
        /// account, LOCAL/NETWORK SERVICE) gets its own target node so the
        /// escalation lands on the right identity.
        /// </summary>
        private string ResolveRunAsNode(GraphBuilder graph, string runAs, string systemNodeId)
        {
            if (string.IsNullOrWhiteSpace(runAs) || IsLocalSystemPrincipal(runAs))
                return systemNodeId;

            string label = PrincipalLabel(runAs);
            string tid = graph.NewId("target", label);
            if (_createdRunAsNodes.Add(tid))
            {
                graph.AddNode(tid, new[] { "PHTarget" }, new Dictionary<string, object>
                {
                    { "name", $"TARGET:{label}@{graph.Hostname}" },
                    { "label", label },
                    { "run_as", runAs },
                    { "hostname", graph.Hostname }
                });
            }
            return tid;
        }

        private static string PrincipalLabel(string principal)
        {
            string n = (principal ?? "").Trim().Replace('/', '\\');
            int slash = n.LastIndexOf('\\');
            return slash >= 0 ? n.Substring(slash + 1) : n;
        }

        // ── COM-handler (ComHandlerAction) targets ───────────────────────────

        /// <summary>
        /// A privileged task whose action is a ComHandler loads the in-proc (or
        /// local) server registered for its CLSID. Two escalation vectors:
        ///   1. the server DLL/EXE on disk is writable (or plantable), or
        ///   2. the CLSID registration key is writable (repoint the server).
        /// </summary>
        private void ProcessComHandlerTarget(
            string taskName, Guid classId, string runAs, string taskFile,
            ISet<string> unprivSids, List<LocalAccountHelper.LocalUser> lowPrivUsers,
            string currentUserId, string systemNodeId, GraphBuilder graph)
        {
            if (classId == Guid.Empty || LimitReached()) return;

            string clsidRel = "CLSID\\{" + classId.ToString().ToUpperInvariant() + "}";
            string module = ResolveComClassModule(classId);

            // Vector 2: writable CLSID registration (repoint the COM server).
            string regTrustee = GetUnprivWritableClsidKey(clsidRel, unprivSids);
            if (!string.IsNullOrEmpty(regTrustee))
            {
                string nid = EnsureTaskNode(graph, taskName, module ?? clsidRel, runAs, taskFile, systemNodeId);
                graph.AddEdge(currentUserId, nid, "PHCanHijackTaskComHandler", new Dictionary<string, object>
                {
                    { "clsid", classId.ToString() }, { "reason", "CLSID key writable by " + regTrustee },
                    { "mitre", "T1546.015" }, { "severity", "HIGH" }
                });
                graph.AddFinding("TaskComHandler", "HIGH",
                    $"Task '{taskName}' COM-handler CLSID {{{classId}}} registration is writable ({regTrustee})",
                    $"Repoint the CLSID server to a payload DLL/EXE. Task runs as {runAs}.");
                Logger.Status($"Hijackable task COM handler: {taskName} -> {{{classId}}}", "finding");
                _findingCount++;
            }

            if (string.IsNullOrEmpty(module)) return;
            _targetsInspected++;

            // Vector 1: writable / plantable server module. Use the SID-based
            // GetWritableTargetReason only (not the token-based TestWritableAcl,
            // which false-positives on System32 under a filtered admin token).
            string writeReason = AclHelpers.GetWritableTargetReason(module, unprivSids);
            var modWriters = AclHelpers.GetNonAdminWriters(module, lowPrivUsers, runAs);

            if (!string.IsNullOrEmpty(writeReason) || modWriters.Count > 0)
            {
                string nid = EnsureTaskNode(graph, taskName, module, runAs, taskFile, systemNodeId);
                if (!string.IsNullOrEmpty(writeReason))
                {
                    graph.AddEdge(currentUserId, nid, "PHCanWriteTaskComHandler", new Dictionary<string, object>
                    {
                        { "module", module }, { "clsid", classId.ToString() },
                        { "reason", writeReason ?? "current user can write module" },
                        { "mitre", "T1546.015" }, { "severity", "HIGH" }
                    });
                    graph.AddFinding("TaskComHandler", "HIGH",
                        $"Writable COM-handler module for task '{taskName}': {module} ({writeReason ?? "current user can write module"})",
                        $"Replace {module}; task runs as {runAs} and loads this COM server.");
                    Logger.Status($"Writable task COM module: {taskName} -> {module}", "finding");
                    _findingCount++;
                }
                foreach (var w in modWriters)
                {
                    string uid = AddLocalUserNode(graph, w.Item1);
                    graph.AddEdge(uid, nid, "PHCanWriteTaskComHandler", new Dictionary<string, object>
                    {
                        { "module", module }, { "clsid", classId.ToString() },
                        { "granted_via", w.Item2 }, { "mitre", "T1546.015" }, { "severity", "HIGH" }
                    });
                    graph.AddFinding("TaskComHandlerCrossUser", "HIGH",
                        $"Task '{taskName}' COM module '{module}' is writable by non-admin user '{w.Item1.Name}' (via {w.Item2})",
                        $"As {w.Item1.Name}: replace {module}; task runs as {runAs}.");
                    _findingCount++;
                }
            }

            // Plantable missing module.
            if (!File.Exists(module))
            {
                string parent = Path.GetDirectoryName(module);
                if (!string.IsNullOrEmpty(parent) && Directory.Exists(parent))
                {
                    string plantReason = AclHelpers.GetWritableTargetReason(module, unprivSids);
                    if (!string.IsNullOrEmpty(plantReason))
                    {
                        string nid = EnsureTaskNode(graph, taskName, module, runAs, taskFile, systemNodeId);
                        graph.AddEdge(currentUserId, nid, "PHCanPlantTaskComHandler", new Dictionary<string, object>
                        {
                            { "module", module }, { "clsid", classId.ToString() },
                            { "reason", plantReason }, { "mitre", "T1546.015" }, { "severity", "HIGH" }
                        });
                        graph.AddFinding("TaskComHandlerMissing", "HIGH",
                            $"Task '{taskName}' COM-handler module missing: {module} ({plantReason})",
                            $"Plant a payload at {module}. Task runs as {runAs}.");
                        _findingCount++;
                    }
                }
            }
        }

        /// <summary>Resolves a CLSID to its on-disk Inproc/Local server module.</summary>
        private static string ResolveComClassModule(Guid classId)
        {
            string sub = "SOFTWARE\\Classes\\CLSID\\{" + classId.ToString().ToUpperInvariant() + "}";
            foreach (RegistryView view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
            {
                foreach (string server in new[] { "InprocServer32", "LocalServer32" })
                {
                    try
                    {
                        using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                        using (var k = baseKey.OpenSubKey(sub + "\\" + server))
                        {
                            string path = ExtractModulePath(k?.GetValue(null) as string);
                            if (!string.IsNullOrEmpty(path)) return path;
                        }
                    }
                    catch { }
                }
            }
            return null;
        }

        private static string ExtractModulePath(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return null;
            string v = Environment.ExpandEnvironmentVariables(raw.Trim());
            if (v.StartsWith("\"", StringComparison.Ordinal))
            {
                int end = v.IndexOf('"', 1);
                if (end > 1) v = v.Substring(1, end - 1);
            }
            v = v.Trim();
            if (string.IsNullOrEmpty(v)) return null;

            // Bare module name (e.g. "scrobj.dll") -> resolve against System32.
            if (!IsLocalAbsolutePath(v) && v.IndexOf('\\') < 0)
            {
                v = Path.Combine(
                    Environment.GetEnvironmentVariable("WINDIR") ?? @"C:\Windows",
                    "System32", v);
            }
            return v;
        }

        /// <summary>
        /// Returns an unprivileged SID that can write the HKLM CLSID registration
        /// key (SetValue / CreateSubKey / WRITE_DAC / WRITE_OWNER), or null.
        /// </summary>
        private static string GetUnprivWritableClsidKey(string clsidRel, ISet<string> unprivSids)
        {
            if (unprivSids == null || unprivSids.Count == 0) return null;
            // NB: do NOT include RegistryRights.WriteKey here — its value (0x20006)
            // carries the STANDARD_RIGHTS/READ_CONTROL bit (0x20000) which is also
            // set in KEY_READ, so it would match every read-only ACE. Test the
            // discrete write bits only.
            var want = RegistryRights.SetValue | RegistryRights.CreateSubKey |
                       RegistryRights.ChangePermissions | RegistryRights.TakeOwnership;

            foreach (RegistryView view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
            {
                try
                {
                    using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                    using (var k = baseKey.OpenSubKey("SOFTWARE\\Classes\\" + clsidRel,
                        RegistryKeyPermissionCheck.ReadSubTree, RegistryRights.ReadPermissions))
                    {
                        if (k == null) continue;
                        var sec = k.GetAccessControl(AccessControlSections.Access);
                        foreach (RegistryAccessRule r in
                            sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                        {
                            if (r.AccessControlType != AccessControlType.Allow) continue;
                            string sid = (r.IdentityReference as SecurityIdentifier)?.Value;
                            if (string.IsNullOrEmpty(sid) || !unprivSids.Contains(sid)) continue;
                            if ((r.RegistryRights & want) != 0) return sid;
                        }
                    }
                }
                catch { }
            }
            return null;
        }

        /// <summary>Reads ComHandler CLSIDs from the on-disk task XML.</summary>
        private static void ReadComHandlersFromTaskFile(string taskFile, List<Guid> results)
        {
            if (!File.Exists(taskFile)) return;
            var doc = new XmlDocument();
            using (var fs = File.OpenRead(taskFile)) doc.Load(fs);

            var ns = new XmlNamespaceManager(doc.NameTable);
            ns.AddNamespace("t", "http://schemas.microsoft.com/windows/2004/02/mit/task");

            var ids = doc.SelectNodes("//t:Actions/t:ComHandler/t:ClassId", ns);
            if (ids == null || ids.Count == 0) ids = doc.SelectNodes("//Actions/ComHandler/ClassId");
            if (ids == null) return;

            foreach (XmlNode node in ids)
            {
                string raw = node?.InnerText?.Trim();
                if (string.IsNullOrEmpty(raw)) continue;
                if (Guid.TryParse(raw.Trim('{', '}', ' '), out Guid g) && g != Guid.Empty)
                    results.Add(g);
            }
        }

        private static string ExpandAndTrim(string value)
        {
            return string.IsNullOrWhiteSpace(value)
                ? string.Empty
                : Environment.ExpandEnvironmentVariables(value).Trim();
        }

        private static string CleanPath(string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return null;
            return value.Trim().Trim('"', '\'').Replace('/', '\\');
        }

        private static string GetFileName(string path)
        {
            string candidate = CleanPath(path) ?? string.Empty;
            int sep = Math.Max(candidate.LastIndexOf('\\'), candidate.LastIndexOf('/'));
            return sep >= 0 ? candidate.Substring(sep + 1) : candidate;
        }

        private static bool IsLocalAbsolutePath(string path)
        {
            if (string.IsNullOrEmpty(path) || path.Length < 3) return false;
            return char.IsLetter(path[0]) && path[1] == ':' && path[2] == '\\' &&
                   !path.StartsWith(@"\\", StringComparison.Ordinal);
        }

        private bool LimitReached()
        {
            if (_timer.ElapsedMilliseconds >= MaxInspectionMs) return true;
            if (_findingCount >= MaxFindings) return true;
            if (_targetsInspected >= MaxTargets) return true;
            return false;
        }

        // Idempotent: creates the task node + PHRunsAs edge only once.
        private readonly HashSet<string> _createdTaskNodes = new HashSet<string>();
        private string EnsureTaskNode(GraphBuilder graph, string taskName,
            string exe, string runAs, string taskFile, string systemNodeId)
        {
            string displayName = taskName.TrimStart('\\');
            // The graph export rejects an empty task_file path. Some call sites
            // (e.g. the SDDL-only path) have no on-disk file handy; derive the
            // canonical task-store path from the task name so the node is valid.
            if (string.IsNullOrEmpty(taskFile))
            {
                taskFile = Path.Combine(
                    Environment.GetEnvironmentVariable("WINDIR") ?? @"C:\Windows",
                    "System32", "Tasks", displayName.Replace('/', '\\'));
            }
            string nid = graph.NewId("task", displayName);
            if (_createdTaskNodes.Add(nid))
            {
                graph.AddNode(nid, new[] { "PHScheduledTask" }, new Dictionary<string, object>
                {
                    { "name", $"TASK:{displayName}@{graph.Hostname}" },
                    { "task_name", displayName },
                    { "executable", exe ?? "" },
                    { "task_file", taskFile ?? "" },
                    { "run_as", runAs ?? "" },
                    { "hostname", graph.Hostname }
                });
                graph.AddEdge(nid, ResolveRunAsNode(graph, runAs, systemNodeId), "PHRunsAs");
            }
            return nid;
        }

        private static string AddLocalUserNode(GraphBuilder graph, LocalAccountHelper.LocalUser u)
        {
            string uid = graph.NewId("user", u.Name);
            graph.AddNode(uid, new[] { "PHLocalUser" }, new Dictionary<string, object>
            {
                { "name", $"USER:{u.Name}@{graph.Hostname}" },
                { "username", u.Name },
                { "sid", u.SID },
                { "is_admin", false },
                { "hostname", graph.Hostname }
            });
            return uid;
        }

        // ── Fallback enumeration methods (registry + XML + schtasks) ────────

        private List<string> EnumerateTaskPathsFromRegistry()
        {
            var paths = new List<string>();
            try
            {
                using (var tree = RegistryKey
                        .OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64)
                        .OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree"))
                {
                    if (tree == null) return paths;
                    CollectTaskTree(tree, "", paths);
                }
            }
            catch { }
            return paths;
        }

        private void CollectTaskTree(RegistryKey key, string prefix, List<string> paths)
        {
            try
            {
                if (key.GetValue("Id") != null && prefix.Length > 0)
                    paths.Add(prefix.TrimStart('\\'));
            }
            catch { }

            string[] subs;
            try { subs = key.GetSubKeyNames(); } catch { return; }
            foreach (string name in subs)
            {
                try
                {
                    using (var child = key.OpenSubKey(name))
                        if (child != null) CollectTaskTree(child, prefix + "\\" + name, paths);
                }
                catch { }
            }
        }

        private void ParseTaskFile(string file, string rel,
            List<(string, string, string, string, string)> results)
        {
            try
            {
                var doc = new XmlDocument();
                using (var fs = File.OpenRead(file)) doc.Load(fs);

                var ns = new XmlNamespaceManager(doc.NameTable);
                ns.AddNamespace("t", "http://schemas.microsoft.com/windows/2004/02/mit/task");

                string runAs = doc.SelectSingleNode("//t:Principals/t:Principal/t:UserId", ns)?.InnerText?.Trim()
                    ?? doc.SelectSingleNode("//Principals/Principal/UserId")?.InnerText?.Trim() ?? "";

                var cmds = doc.SelectNodes("//t:Actions/t:Exec/t:Command", ns);
                if (cmds == null || cmds.Count == 0) cmds = doc.SelectNodes("//Actions/Exec/Command");
                if (cmds == null) return;

                var argNodes = doc.SelectNodes("//t:Actions/t:Exec/t:Arguments", ns);
                if (argNodes == null || argNodes.Count == 0)
                    argNodes = doc.SelectNodes("//Actions/Exec/Arguments");

                for (int i = 0; i < cmds.Count; i++)
                {
                    string exe = cmds[i]?.InnerText?.Trim().Trim('"', ' ') ?? "";
                    string args = (argNodes != null && i < argNodes.Count)
                        ? argNodes[i]?.InnerText?.Trim() ?? "" : "";
                    if (!string.IsNullOrEmpty(exe))
                        results.Add((rel, Environment.ExpandEnvironmentVariables(exe),
                            Environment.ExpandEnvironmentVariables(args), runAs, file));
                }
            }
            catch { }
        }

        private List<(string taskName, string exe, string args, string runAs, string taskFile)>
            EnumerateTasksFromDir(string tasksDir)
        {
            var results = new List<(string, string, string, string, string)>();
            try
            {
                if (!Directory.Exists(tasksDir)) return results;
                foreach (string file in SafeEnumerateFiles(tasksDir))
                {
                    string rel = file.Substring(tasksDir.Length).TrimStart('\\', '/');
                    ParseTaskFile(file, rel, results);
                }
            }
            catch { }
            return results;
        }

        private static IEnumerable<string> SafeEnumerateFiles(string root)
        {
            var stack = new Stack<string>();
            stack.Push(root);
            while (stack.Count > 0)
            {
                string dir = stack.Pop();
                string[] files = null;
                try { files = Directory.GetFiles(dir); } catch { }
                if (files != null)
                    foreach (var f in files) yield return f;
                string[] subs = null;
                try { subs = Directory.GetDirectories(dir); } catch { }
                if (subs != null)
                    foreach (var s in subs) stack.Push(s);
            }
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
            catch { return null; }
        }

        private List<(string taskName, string exe, string args, string runAs)>
            ParseTasksFromXml(string rawXml)
        {
            var results = new List<(string, string, string, string)>();
            string[] xmlDocs = Regex.Split(rawXml, @"(?=<\?xml\s)", RegexOptions.IgnoreCase);
            if (xmlDocs.Length <= 1) xmlDocs = new[] { rawXml };

            foreach (string d in xmlDocs)
            {
                string trimmed = d.Trim();
                if (string.IsNullOrEmpty(trimmed)) continue;
                try { ParseSingleTaskXml(trimmed, results); }
                catch { }
            }

            if (results.Count == 0) FallbackCsvParse(results);
            return results;
        }

        private void ParseSingleTaskXml(string xml, List<(string, string, string, string)> results)
        {
            var doc = new XmlDocument();
            doc.LoadXml(xml);
            var nsMgr = new XmlNamespaceManager(doc.NameTable);
            nsMgr.AddNamespace("t", "http://schemas.microsoft.com/windows/2004/02/mit/task");

            string taskName = doc.SelectSingleNode("//t:RegistrationInfo/t:URI", nsMgr)?.InnerText?.Trim()
                ?? doc.SelectSingleNode("//RegistrationInfo/URI")?.InnerText?.Trim() ?? "";
            if (taskName.StartsWith("\\")) taskName = taskName.TrimStart('\\');

            string runAs = doc.SelectSingleNode("//t:Principals/t:Principal/t:UserId", nsMgr)?.InnerText?.Trim()
                ?? doc.SelectSingleNode("//Principals/Principal/UserId")?.InnerText?.Trim() ?? "";

            XmlNodeList execNodes = doc.SelectNodes("//t:Actions/t:Exec/t:Command", nsMgr);
            if (execNodes == null || execNodes.Count == 0)
                execNodes = doc.SelectNodes("//Actions/Exec/Command");

            XmlNodeList argNodes = doc.SelectNodes("//t:Actions/t:Exec/t:Arguments", nsMgr);
            if (argNodes == null || argNodes.Count == 0)
                argNodes = doc.SelectNodes("//Actions/Exec/Arguments");

            if (execNodes != null)
            {
                for (int i = 0; i < execNodes.Count; i++)
                {
                    string exePath = execNodes[i]?.InnerText?.Trim().Trim('"', ' ') ?? "";
                    string argsStr = (argNodes != null && i < argNodes.Count)
                        ? argNodes[i]?.InnerText?.Trim() ?? "" : "";
                    if (!string.IsNullOrEmpty(exePath))
                        results.Add((taskName, exePath, argsStr, runAs));
                }
            }
        }

        private void FallbackCsvParse(List<(string, string, string, string)> results)
        {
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
                    if (currentTask != null && currentExe != null && currentUser != null)
                        results.Add((currentTask.TrimStart('\\'), currentExe, "", currentUser));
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
                results.Add((currentTask.TrimStart('\\'), currentExe, "", currentUser));
        }
    }
}
