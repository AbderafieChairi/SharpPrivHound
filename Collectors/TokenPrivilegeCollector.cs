using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    /// <summary>
    /// Covers check 5 from PrivHound.ps1:
    ///   5. Token Privileges (SeImpersonate, SeDebug, SeBackup, etc.)
    /// Uses whoami /priv output and P/Invoke GetTokenInformation.
    /// </summary>
    public class TokenPrivilegeCollector : ICollector
    {
        public string Name => "TokenPrivileges";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        private static readonly string[] DangerousPrivileges = new[]
        {
            "SeImpersonatePrivilege",
            "SeAssignPrimaryTokenPrivilege",
            "SeBackupPrivilege",
            "SeRestorePrivilege",
            "SeDebugPrivilege",
            "SeTakeOwnershipPrivilege",
            "SeLoadDriverPrivilege",
            "SeCreateTokenPrivilege",
            "SeTcbPrivilege",
            "SeManageVolumePrivilege"
        };

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Checking token privileges...", "info");
            int count = 0;

            // Run whoami /priv to enumerate token privileges
            string[] whoamiOutput = GetWhoamiPrivOutput();
            if (whoamiOutput == null || whoamiOutput.Length == 0)
            {
                Logger.Status("Failed to run whoami /priv", "warn");
                return;
            }

            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemNodeId = graph.NewId("target", "SYSTEM");
            string adminNodeId = graph.NewId("target", "LocalAdmin");

            foreach (string priv in DangerousPrivileges)
            {
                string matchLine = null;
                foreach (string line in whoamiOutput)
                {
                    if (line.TrimStart().StartsWith(priv, StringComparison.OrdinalIgnoreCase))
                    {
                        matchLine = line;
                        break;
                    }
                }

                if (matchLine == null) continue;

                bool enabled = matchLine.IndexOf("Enabled", StringComparison.OrdinalIgnoreCase) >= 0;
                string severity = enabled ? "HIGH" : "MEDIUM";

                var (technique, abuseInfo) = GetPrivilegeAbuse(priv);

                string nid = graph.NewId("priv", priv);
                graph.AddNode(nid, new[] { "PHTokenPrivilege" }, new Dictionary<string, object>
                {
                    { "name", $"{priv}@{graph.Hostname}" },
                    { "privilege", priv },
                    { "enabled", enabled },
                    { "hostname", graph.Hostname }
                });

                graph.AddEdge(currentUserId, nid, "PHHasPrivilege",
                    new Dictionary<string, object> { { "mitre", "T1134.001" } });
                graph.AddEdge(nid, systemNodeId, "PHCanEscalateTo",
                    new Dictionary<string, object>
                    {
                        { "technique", technique },
                        { "mitre", "T1134.001" },
                        { "abuse_info", abuseInfo }
                    });

                // Sub-chain edges for specific privileges
                if (priv == "SeBackupPrivilege")
                {
                    string samNid = graph.NewId("sensfile", "SAM_hive");
                    graph.AddNode(samNid, new[] { "PHSensitiveFile" }, new Dictionary<string, object>
                    {
                        { "name", $"FILE:SAM@{graph.Hostname}" },
                        { "file_path", @"HKLM\SAM" },
                        { "description", "SAM registry hive (local account hashes)" },
                        { "hostname", graph.Hostname }
                    });

                    string sysHiveNid = graph.NewId("sensfile", "SYSTEM_hive");
                    graph.AddNode(sysHiveNid, new[] { "PHSensitiveFile" }, new Dictionary<string, object>
                    {
                        { "name", $"FILE:SYSTEM@{graph.Hostname}" },
                        { "file_path", @"HKLM\SYSTEM" },
                        { "description", "SYSTEM registry hive (boot key)" },
                        { "hostname", graph.Hostname }
                    });

                    graph.AddEdge(nid, samNid, "PHCanReadProtected",
                        new Dictionary<string, object> { { "technique", @"reg save HKLM\SAM" } });
                    graph.AddEdge(nid, sysHiveNid, "PHCanReadProtected",
                        new Dictionary<string, object> { { "technique", @"reg save HKLM\SYSTEM" } });
                    graph.AddEdge(samNid, adminNodeId, "PHCanExtractHashes",
                        new Dictionary<string, object> { { "technique", "secretsdump / mimikatz lsadump::sam" } });
                }

                if (priv == "SeRestorePrivilege")
                    graph.AddEdge(nid, systemNodeId, "PHCanWriteProtected",
                        new Dictionary<string, object> { { "technique", "Overwrite protected service binary or DLL" } });

                if (priv == "SeDebugPrivilege")
                    graph.AddEdge(nid, systemNodeId, "PHCanInjectInto",
                        new Dictionary<string, object> { { "technique", "Inject into SYSTEM process (winlogon, lsass)" } });

                string state = enabled ? "Enabled" : "Disabled";
                graph.AddFinding("Priv", severity, $"Has {priv} ({state})", technique);
                Logger.Status($"Dangerous privilege: {priv} ({state})", "finding");
                count++;
            }

            Logger.Status($"Found {count} dangerous privilege(s)", count > 0 ? "finding" : "info");
        }

        private string[] GetWhoamiPrivOutput()
        {
            try
            {
                var proc = new System.Diagnostics.Process
                {
                    StartInfo = new System.Diagnostics.ProcessStartInfo
                    {
                        FileName = "whoami",
                        Arguments = "/priv",
                        RedirectStandardOutput = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    }
                };
                proc.Start();
                string output = proc.StandardOutput.ReadToEnd();
                proc.WaitForExit();
                return output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            }
            catch
            {
                return null;
            }
        }

        private (string technique, string abuseInfo) GetPrivilegeAbuse(string priv)
        {
            return priv switch
            {
                "SeImpersonatePrivilege" => (
                    "Token impersonation via named pipe/COM coercion",
                    "Coerce a SYSTEM-level authentication to a named pipe or COM object, then impersonate the resulting token. Tools: PrintSpoofer, RoguePotato, GodPotato. See MITRE T1134.001."),
                "SeAssignPrimaryTokenPrivilege" => (
                    "Token impersonation",
                    "Same technique as SeImpersonate. Coerce and impersonate a SYSTEM token via named pipe relay. See MITRE T1134.001."),
                "SeBackupPrivilege" => (
                    "Read protected registry hives",
                    "Export SAM and SYSTEM hives with backup privilege, then extract password hashes offline. See MITRE T1003.002."),
                "SeRestorePrivilege" => (
                    "Write any file",
                    "Grants write access to any file bypassing ACLs. Replace a service binary or DLL loaded by a SYSTEM process. See MITRE T1574.010."),
                "SeDebugPrivilege" => (
                    "Process injection / credential dump",
                    "Attach to any process including SYSTEM. Inject into a privileged process or dump credentials from memory. See MITRE T1055."),
                "SeTakeOwnershipPrivilege" => (
                    "Take ownership of protected objects",
                    "Take ownership of protected files or service registry keys, grant yourself full access, then modify. See MITRE T1222."),
                "SeLoadDriverPrivilege" => (
                    "Load vulnerable kernel driver",
                    "Load a vulnerable signed kernel driver, then exploit it to gain kernel-level code execution. See MITRE T1068."),
                "SeCreateTokenPrivilege" => (
                    "Create arbitrary tokens",
                    "Create a token with SYSTEM privileges using NtCreateToken API. See MITRE T1134.001."),
                "SeTcbPrivilege" => (
                    "Act as part of OS",
                    "Full SYSTEM-equivalent. Create tokens for any user without credentials via logon API. See MITRE T1134.001."),
                "SeManageVolumePrivilege" => (
                    "Arbitrary file write via IOCTL",
                    "Gain write access to system files via volume management IOCTL, then DLL hijack a SYSTEM service. See MITRE T1574.001."),
                _ => ("Privilege abuse", "Research specific abuse for this privilege. See MITRE T1134.001.")
            };
        }
    }
}
