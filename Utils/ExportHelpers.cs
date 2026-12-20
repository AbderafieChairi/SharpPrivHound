using System.IO;
using System.Collections.Generic;
using System.IO.Compression;
using System;
using System.Linq;
using SharpPrivHound.Models;

namespace SharpPrivHound.Utils
{
    public static class ExportHelpers
    {
        public static void ExportOpenGraphJson(GraphBuilder graph, string path,
            bool includeSecrets = false)
        {
            ValidateGraph(graph);
            // Reverted to match original PrivHound.ps1 format for generic ingestion support
            var nodes = new List<object>();
            foreach (Node node in graph.Nodes)
            {
                nodes.Add(new Dictionary<string, object>
                {
                    { "id", node.Id },
                    { "kinds", node.Kinds },
                    { "properties", node.Properties }
                });
            }
            var edges = new List<object>();
            foreach (Edge edge in graph.Edges)
            {
                edges.Add(new Dictionary<string, object>
                {
                    { "start", new Dictionary<string, object>
                        { { "value", edge.Start.Value }, { "match_by", edge.Start.MatchBy } } },
                    { "end", new Dictionary<string, object>
                        { { "value", edge.End.Value }, { "match_by", edge.End.MatchBy } } },
                    { "kind", edge.Kind },
                    { "properties", edge.Properties }
                });
            }
            var findings = new List<object>();
            foreach (Finding finding in graph.Findings)
            {
                findings.Add(new Dictionary<string, object>
                {
                    { "check", finding.Check },
                    { "severity", finding.Severity },
                    { "description", finding.Description },
                    { "abuse_info", finding.AbuseInfo }
                });
            }
            var diagnostics = new List<object>();
            foreach (Diagnostic diagnostic in graph.Diagnostics)
            {
                diagnostics.Add(new Dictionary<string, object>
                {
                    { "collector", diagnostic.Collector },
                    { "operation", diagnostic.Operation },
                    { "code", diagnostic.Code },
                    { "severity", diagnostic.Severity },
                    { "message", diagnostic.Message },
                    { "path", diagnostic.Path },
                    { "exception_type", diagnostic.ExceptionType }
                });
            }
            var payload = new Dictionary<string, object>
            {
                { "metadata", new Dictionary<string, object> { { "source_kind", "" } } },
                { "graph", new Dictionary<string, object>
                    { { "nodes", nodes }, { "edges", edges } } },
                { "extracted_credentials", graph.GetExtractedCredentials(includeSecrets) },
                { "validated_credentials", graph.GetValidatedCredentials(includeSecrets) },
                { "findings", findings },
                { "diagnostics", diagnostics }
            };

            string json = SimpleJsonParser.SerializeIndented(payload);
            File.WriteAllText(path, json);
        }

        public static void ValidateGraph(GraphBuilder graph)
        {
            if (graph == null)
                throw new ArgumentNullException("graph");

            var nodeIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (Node node in graph.Nodes)
            {
                if (node == null)
                    throw new InvalidDataException("Graph contains a null node.");
                if (string.IsNullOrWhiteSpace(node.Id))
                    throw new InvalidDataException("Graph contains a node with an empty ID.");
                if (!nodeIds.Add(node.Id))
                    throw new InvalidDataException($"Duplicate node ID: {node.Id}");
                if (node.Kinds == null || node.Kinds.Length == 0 ||
                    node.Kinds.Any(string.IsNullOrWhiteSpace))
                    throw new InvalidDataException($"Node {node.Id} has no valid kind.");
                if (node.Properties == null || node.Properties.Count == 0)
                    throw new InvalidDataException($"Node {node.Id} has no properties.");

                foreach (KeyValuePair<string, object> property in node.Properties)
                {
                    if (property.Value is string text)
                        ValidateTextValue(node.Id, property.Key, text);
                }
            }

            var edgeIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (Edge edge in graph.Edges)
            {
                if (edge == null)
                    throw new InvalidDataException("Graph contains a null edge.");
                if (edge.Start == null || edge.End == null)
                    throw new InvalidDataException("Graph contains an edge with a missing endpoint.");
                if (string.IsNullOrWhiteSpace(edge.Start.Value) ||
                    string.IsNullOrWhiteSpace(edge.End.Value))
                    throw new InvalidDataException("Graph contains an edge with an empty endpoint.");
                if (!nodeIds.Contains(edge.Start.Value))
                    throw new InvalidDataException($"Edge start references unknown node {edge.Start.Value}");
                if (!nodeIds.Contains(edge.End.Value))
                    throw new InvalidDataException($"Edge end references unknown node {edge.End.Value}");
                if (string.IsNullOrWhiteSpace(edge.Kind))
                    throw new InvalidDataException("Graph contains an edge with an empty kind.");

                string edgeId = edge.Start.Value + "|" + edge.End.Value + "|" + edge.Kind;
                if (!edgeIds.Add(edgeId))
                    throw new InvalidDataException($"Duplicate edge: {edgeId}");
            }
        }

        private static void ValidateTextValue(string nodeId, string propertyName,
            string value)
        {
            if (value.IndexOf('\0') >= 0)
                throw new InvalidDataException(
                    $"Node {nodeId} property {propertyName} contains a null character.");

            if (propertyName.IndexOf("path", StringComparison.OrdinalIgnoreCase) >= 0 ||
                propertyName.IndexOf("file", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                if (string.IsNullOrWhiteSpace(value))
                    throw new InvalidDataException(
                        $"Node {nodeId} property {propertyName} contains an empty path.");
                if (value.Length > 32767)
                    throw new InvalidDataException(
                        $"Node {nodeId} property {propertyName} contains an oversized path.");
            }
        }

        public static Dictionary<string, object> GetPrivHoundCustomNodes()
        {
            return new Dictionary<string, object>
            {
                { "PHUser", new { icon = new { name = "fa-user-secret", color = "#58a6ff", type = "font-awesome" } } },
                { "PHPrivTarget", new { icon = new { name = "fa-crown", color = "#f85149", type = "font-awesome" } } },
                { "PHEndpoint", new { icon = new { name = "fa-desktop", color = "#8b949e", type = "font-awesome" } } },
                { "PHService", new { icon = new { name = "fa-gear", color = "#d29922", type = "font-awesome" } } },
                { "PHUnquotedPath", new { icon = new { name = "fa-route", color = "#f0883e", type = "font-awesome" } } },
                { "PHWritablePath", new { icon = new { name = "fa-folder-open", color = "#da3633", type = "font-awesome" } } },
                { "PHRegistryMisconfig", new { icon = new { name = "fa-key", color = "#f85149", type = "font-awesome" } } },
                { "PHTokenPrivilege", new { icon = new { name = "fa-shield-halved", color = "#a371f7", type = "font-awesome" } } },
                { "PHScheduledTask", new { icon = new { name = "fa-clock", color = "#7ee787", type = "font-awesome" } } },
                { "PHAutoRun", new { icon = new { name = "fa-play", color = "#f0883e", type = "font-awesome" } } },
                { "PHWritableRegKey", new { icon = new { name = "fa-pen-to-square", color = "#da3633", type = "font-awesome" } } },
                { "PHStoredCredential", new { icon = new { name = "fa-unlock", color = "#f85149", type = "font-awesome" } } },
                { "PHGPPPassword", new { icon = new { name = "fa-key", color = "#f85149", type = "font-awesome" } } },
                { "PHUnattendFile", new { icon = new { name = "fa-file-lines", color = "#f0883e", type = "font-awesome" } } },
                { "PHPSHistory", new { icon = new { name = "fa-terminal", color = "#58a6ff", type = "font-awesome" } } },
                { "PHSensitiveFile", new { icon = new { name = "fa-file-shield", color = "#f0883e", type = "font-awesome" } } },
                { "PHUACBypass", new { icon = new { name = "fa-shield", color = "#f85149", type = "font-awesome" } } },
                { "PHWritableProgramDir", new { icon = new { name = "fa-folder", color = "#da3633", type = "font-awesome" } } },
                { "PHLocalUser", new { icon = new { name = "fa-user", color = "#d29922", type = "font-awesome" } } },
                { "PHUserProfile", new { icon = new { name = "fa-address-card", color = "#58a6ff", type = "font-awesome" } } },
                { "PHJITAdminTool", new { icon = new { name = "fa-user-clock", color = "#f0883e", type = "font-awesome" } } },
                { "PHPrintSpooler", new { icon = new { name = "fa-print", color = "#f85149", type = "font-awesome" } } },
                { "PHWSUSConfig", new { icon = new { name = "fa-download", color = "#f85149", type = "font-awesome" } } },
                { "PHSCCMCredential", new { icon = new { name = "fa-server", color = "#f85149", type = "font-awesome" } } },
                { "PHCOMHijack", new { icon = new { name = "fa-puzzle-piece", color = "#a371f7", type = "font-awesome" } } },
                { "PHNamedPipe", new { icon = new { name = "fa-faucet", color = "#f0883e", type = "font-awesome" } } },
                { "PHCachedCreds", new { icon = new { name = "fa-database", color = "#d29922", type = "font-awesome" } } },
                { "PHWMISubscription", new { icon = new { name = "fa-bolt", color = "#a371f7", type = "font-awesome" } } },
                { "PHWebClientRelay", new { icon = new { name = "fa-share-nodes", color = "#f85149", type = "font-awesome" } } },
                { "PHShadowCopy", new { icon = new { name = "fa-hard-drive", color = "#8b949e", type = "font-awesome" } } },
                { "PHUnattendedFile", new { icon = new { name = "fa-file-code", color = "#f0883e", type = "font-awesome" } } },
                { "PHRegistryHiveBackup", new { icon = new { name = "fa-database", color = "#f85149", type = "font-awesome" } } },
                { "PHRecycledFile", new { icon = new { name = "fa-trash-can", color = "#d29922", type = "font-awesome" } } },
                { "PHLinuxShell", new { icon = new { name = "fa-linux", color = "#8b949e", type = "font-awesome" } } },
                { "PHPipeServer", new { icon = new { name = "fa-server", color = "#a371f7", type = "font-awesome" } } }
            };
        }

        public static void ExportCustomNodesJson(string path)
        {
            var payload = new Dictionary<string, object>
            {
                { "custom_types", GetPrivHoundCustomNodes() }
            };
            string json = SimpleJsonParser.SerializeIndented(payload);
            File.WriteAllText(path, json);
        }
        public static void ZipOutputFile(string jsonPath)
        {
            string zipPath = Path.ChangeExtension(jsonPath, ".zip");
            if (File.Exists(zipPath)) File.Delete(zipPath);

            using (var zipStream = new FileStream(zipPath, FileMode.Create))
            using (var archive = new System.IO.Compression.ZipArchive(zipStream, System.IO.Compression.ZipArchiveMode.Create))
            {
                archive.CreateEntryFromFile(jsonPath, Path.GetFileName(jsonPath));
            }
            Logger.Info($"Zipped output to {zipPath}");
        }

        public static List<SharpPrivHound.Models.SavedQuery> GetPrivHoundSavedQueries()
        {
            return new List<SharpPrivHound.Models.SavedQuery>
            {
                new SharpPrivHound.Models.SavedQuery { Name = "All PrivHound paths to SYSTEM", Query = "MATCH p=(u:PHUser)-[*1..5]->(t:PHPrivTarget) WHERE t.account = \"NT AUTHORITY\\\\SYSTEM\" RETURN p", Description = "Show all paths from current users to SYSTEM account" },
                new SharpPrivHound.Models.SavedQuery { Name = "All PrivHound paths to Local Admin", Query = "MATCH p=(u:PHUser)-[*1..5]->(t:PHPrivTarget) WHERE t.account = \"BUILTIN\\\\Administrators\" RETURN p", Description = "Show all paths from current users to Local Administrators" },
                new SharpPrivHound.Models.SavedQuery { Name = "Full PrivHound graph", Query = "MATCH p=()-[:PHCanModifyService|PHCanWriteServiceBinary|PHCanHijackPath|PHCanWriteTo|PHDLLHijackTo|PHCanExploit|PHHasPrivilege|PHCanEscalateTo|PHCanWriteTaskBinary|PHCanWriteAutorun|PHCanModifyRegKey|PHCanReadCreds|PHHasStoredCreds|PHCanDecryptGPP|PHCanReadHistory|PHCanAccessFile|PHCanBypassUAC|PHCanWriteProgDir|PHCanLoginAs|PHMemberOf|PHHostsBinaryFor|PHRunsAsUser|PHRunsAs|PHEscalatesTo|PHExecutesAs|PHHosts|PHHasSessionOn|PHCanReadProtected|PHCanExtractHashes|PHCanWriteProtected|PHCanInjectInto|PHCanLoginViaRunas|PHCanAccessProfile|PHProfileContains|PHContainsCreds|PHCanRequestJIT|PHGrantsTempAdmin|PHCanExploitSpooler|PHCanExploitWSUS|PHCanReadNAA|PHCanHijackCOM|PHCanImpersonatePipe|PHHasCachedCreds|PHCanModifyWMI|PHCanRelayWebClient|PHCanWriteRecoveryBin|PHCanAccessShadowCopy|PHContainsSensitiveFile]->() RETURN p", Description = "Full PrivHound attack graph (all nodes and edges)" },
                new SharpPrivHound.Models.SavedQuery { Name = "Modifiable services running as SYSTEM", Query = "MATCH p=(u:PHUser)-[:PHCanModifyService]->(s:PHService)-[:PHRunsAs]->(t:PHPrivTarget) RETURN p", Description = "Find services where the user can modify binary paths" },
                new SharpPrivHound.Models.SavedQuery { Name = "Services with writable binaries", Query = "MATCH p=(u:PHUser)-[:PHCanWriteServiceBinary]->(s:PHService)-[:PHRunsAs]->(t:PHPrivTarget) RETURN p", Description = "Find services where the user can replace the executable" },
                new SharpPrivHound.Models.SavedQuery { Name = "Non-admin users who can take over a service -> SYSTEM", Query = "MATCH p=(lu:PHLocalUser)-[:PHCanChangeServiceConf|PHCanWriteService]->(s:PHService)-[:PHRunsAs]->(t:PHPrivTarget) WHERE lu.is_admin = false RETURN p", Description = "Cross-user: any non-admin local user that can change a service config or write its DACL/owner, reaching SYSTEM" },
                new SharpPrivHound.Models.SavedQuery { Name = "Who can start/stop which services", Query = "MATCH p=(lu)-[:PHCanStartService|PHCanStopService]->(s:PHService) RETURN p", Description = "Granular start/stop service control per user" },
                new SharpPrivHound.Models.SavedQuery { Name = "Unquoted service path hijacking", Query = "MATCH p=(u:PHUser)-[:PHCanHijackPath]->(uq:PHUnquotedPath)-[:PHRunsAs]->(t:PHPrivTarget) RETURN p", Description = "Find services with unquoted paths and writable intermediate dirs" },
                new SharpPrivHound.Models.SavedQuery { Name = "Writable PATH directories (DLL hijack)", Query = "MATCH p=(u:PHUser)-[:PHCanWriteTo]->(d:PHWritablePath)-[:PHDLLHijackTo]->(t:PHPrivTarget) RETURN p", Description = "Find directories in PATH where DLLs can be planted" },
                new SharpPrivHound.Models.SavedQuery { Name = "Dangerous token privileges -> SYSTEM", Query = "MATCH p=(u:PHUser)-[:PHHasPrivilege]->(priv:PHTokenPrivilege)-[:PHCanEscalateTo]->(t:PHPrivTarget) RETURN p", Description = "Find users with dangerous Windows privileges" },
                new SharpPrivHound.Models.SavedQuery { Name = "SeBackup: Hive export -> Admin", Query = "MATCH p=(u:PHUser)-[:PHHasPrivilege]->(priv:PHTokenPrivilege)-[:PHCanReadProtected]->(f:PHSensitiveFile)-[:PHCanExtractHashes]->(t:PHPrivTarget) RETURN p", Description = "Path from SeBackupPrivilege to local hashes" },
                new SharpPrivHound.Models.SavedQuery { Name = "AlwaysInstallElevated path", Query = "MATCH p=(u:PHUser)-[:PHCanExploit]->(r:PHRegistryMisconfig)-[:PHEscalatesTo]->(t:PHPrivTarget) RETURN p", Description = "Check if MSI installations run as SYSTEM" },
                new SharpPrivHound.Models.SavedQuery { Name = "Writable scheduled task binaries", Query = "MATCH p=(u:PHUser)-[:PHCanWriteTaskBinary]->(task:PHScheduledTask)-[:PHRunsAs]->(t:PHPrivTarget) RETURN p", Description = "Find scheduled tasks where user can replace binaries" },
                new SharpPrivHound.Models.SavedQuery { Name = "Non-admin users who can take over a scheduled task", Query = "MATCH p=(lu:PHLocalUser)-[:PHCanWriteTaskBinary|PHCanChangeTaskRunAs|PHCanChangeTaskActions|PHCanChangeTaskSettings|PHCanChangeTaskACL|PHCanTakeTaskOwnership]->(task:PHScheduledTask)-[:PHRunsAs]->(t:PHPrivTarget) WHERE lu.is_admin = false RETURN p", Description = "Cross-user: any non-admin that can replace a task binary, change its config (RunAs/Actions/Settings), change its ACL, or take ownership - reaching the task run account" },
                new SharpPrivHound.Models.SavedQuery { Name = "Stored/cached credentials", Query = "MATCH p=(u:PHUser)-[:PHHasStoredCreds|PHCanReadCreds]->(c:PHStoredCredential) RETURN p", Description = "Show all stored or cached credentials found" },
                new SharpPrivHound.Models.SavedQuery { Name = "GPP cached password files -> Admin", Query = "MATCH p=(u:PHUser)-[:PHCanDecryptGPP]->(g:PHGPPPassword)-[:PHCanLoginAs]->(lu:PHLocalUser)-[:PHMemberOf]->(t:PHPrivTarget) RETURN p", Description = "Escalation via Group Policy Preferences passwords" },
                new SharpPrivHound.Models.SavedQuery { Name = "Credential login paths to Admin", Query = "MATCH p=(u:PHUser)-[:PHCanReadCreds|PHCanDecryptGPP]->(c)-[:PHCanLoginAs]->(lu:PHLocalUser)-[:PHMemberOf]->(t:PHPrivTarget) RETURN p", Description = "Full multi-hop paths using discovered credentials" },
                new SharpPrivHound.Models.SavedQuery { Name = "Writable program dir -> SYSTEM service", Query = "MATCH p=(u:PHUser)-[:PHCanWriteProgDir]->(d:PHWritableProgramDir)-[:PHHostsBinaryFor]->(s:PHService)-[:PHRunsAs]->(t:PHPrivTarget) RETURN p", Description = "Escalation via writable application directories" },
                new SharpPrivHound.Models.SavedQuery { Name = "Cross-user profile access -> Admin", Query = "MATCH p=(u:PHUser)-[:PHCanAccessProfile]->(prof:PHUserProfile)-[:PHProfileContains]->(f:PHSensitiveFile)-[:PHCanLoginAs]->(lu:PHLocalUser)-[:PHMemberOf]->(t:PHPrivTarget) RETURN p", Description = "Escalation via other users profile data" },
                new SharpPrivHound.Models.SavedQuery { Name = "PowerShell history -> Admin", Query = "MATCH p=(u:PHUser)-[:PHCanReadHistory]->(h:PHPSHistory)-[:PHCanLoginAs]->(lu:PHLocalUser)-[:PHMemberOf]->(t:PHPrivTarget) RETURN p", Description = "Escalation via credentials found in PS history" },
                new SharpPrivHound.Models.SavedQuery { Name = "UAC bypass opportunities", Query = "MATCH p=(u:PHUser)-[:PHCanBypassUAC]->(uac:PHUACBypass)-[:PHEscalatesTo]->(t:PHPrivTarget) RETURN p", Description = "Find local users that can bypass UAC prompts" },
                new SharpPrivHound.Models.SavedQuery { Name = "JIT admin tool -> temporary admin", Query = "MATCH p=(u:PHUser)-[:PHCanRequestJIT]->(jit:PHJITAdminTool)-[:PHGrantsTempAdmin]->(t:PHPrivTarget) RETURN p", Description = "Find temporary admin elevation tools" },
                new SharpPrivHound.Models.SavedQuery { Name = "Print Spooler / PrintNightmare", Query = "MATCH p=(u:PHUser)-[:PHCanExploitSpooler]->(ps:PHPrintSpooler)-[:PHEscalatesTo]->(t:PHPrivTarget) RETURN p", Description = "Vulnerable Print Spooler configuration" },
                new SharpPrivHound.Models.SavedQuery { Name = "WSUS HTTP MITM -> SYSTEM", Query = "MATCH p=(u:PHUser)-[:PHCanExploitWSUS]->(ws:PHWSUSConfig)-[:PHEscalatesTo]->(t:PHPrivTarget) RETURN p", Description = "Vulnerable WSUS HTTP configuration" },
                new SharpPrivHound.Models.SavedQuery { Name = "SCCM NAA -> login -> Admin", Query = "MATCH p=(u:PHUser)-[:PHCanReadNAA]->(sccm:PHSCCMCredential)-[:PHCanLoginAs]->(lu:PHLocalUser)-[:PHMemberOf]->(t:PHPrivTarget) RETURN p", Description = "Escalation via SCCM Network Access Account" },
                new SharpPrivHound.Models.SavedQuery { Name = "COM hijack -> privileged execution", Query = "MATCH p=(u:PHUser)-[:PHCanHijackCOM]->(com:PHCOMHijack)-[:PHExecutesAs]->(t:PHPrivTarget) RETURN p", Description = "Privilege escalation via COM object hijacking" },
                new SharpPrivHound.Models.SavedQuery { Name = "Named pipe impersonation -> SYSTEM", Query = "MATCH p=(u:PHUser)-[:PHCanImpersonatePipe]->(pipe:PHNamedPipe)-[:PHRunsAs]->(t:PHPrivTarget) RETURN p", Description = "Escalation via named pipe token impersonation" },
                new SharpPrivHound.Models.SavedQuery { Name = "WMI subscription -> SYSTEM", Query = "MATCH p=(u:PHUser)-[:PHCanModifyWMI]->(wmi:PHWMISubscription)-[:PHRunsAs]->(t:PHPrivTarget) RETURN p", Description = "Escalation via writable WMI event consumers" },
                new SharpPrivHound.Models.SavedQuery { Name = "WebClient relay -> SYSTEM", Query = "MATCH p=(u:PHUser)-[:PHCanRelayWebClient]->(wc:PHWebClientRelay)-[:PHEscalatesTo]->(t:PHPrivTarget) RETURN p", Description = "Escalation via WebClient NTLM relay (RBCD/ShadowCreds)" },
                new SharpPrivHound.Models.SavedQuery { Name = "Shadow copy -> Sam/System -> Admin", Query = "MATCH p=(u:PHUser)-[:PHCanAccessShadowCopy]->(sc:PHShadowCopy)-[:PHContainsSensitiveFile]->(f:PHSensitiveFile)-[:PHCanExtractHashes]->(t:PHPrivTarget) RETURN p", Description = "Escalation by extracting SAM/SYSTEM from shadow copies" }
            };
        }
    }
}
