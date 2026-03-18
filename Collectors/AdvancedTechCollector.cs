using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    /// <summary>
    /// Check 24: Named Pipe Permissions — SYSTEM-owned pipes with permissive ACLs → impersonation.
    /// Check 26: WMI Event Subscriptions — writable consumer binaries/scripts.
    /// Check 27: WebClient Relay — WebClient service present + domain join → NTLM relay potential.
    /// </summary>
    public class AdvancedTechCollector : ICollector
    {
        public string Name => "AdvancedTech";

        public void Execute(GraphBuilder graph)
        {
            CheckNamedPipes(graph);
            CheckWMISubscriptions(graph);
            CheckWebClientRelay(graph);
        }

        // ── CHECK 24: Named Pipes ──────────────────────────────────
        private void CheckNamedPipes(GraphBuilder graph)
        {
            Logger.Status("Checking named pipe permissions...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemNodeId = graph.NewId("target", "SYSTEM");

            // High-value SYSTEM-owned pipes known to be impersonatable
            string[] knownVulnerablePipes =
            {
                "spoolss",     // Print Spooler
                "efsrpc",      // EFS (used in PetitPotam)
                "lsarpc",      // LSARPC
                "samr",        // SAM Remote Protocol
                "netlogon"     // Netlogon
            };

            try
            {
                string[] allPipes = Directory.GetFiles(@"\\.\pipe\");
                foreach (string pipePath in allPipes)
                {
                    string pipeName = pipePath.Replace(@"\\.\pipe\", "").ToLowerInvariant();

                    bool isKnownVulnerable = false;
                    foreach (string vp in knownVulnerablePipes)
                        if (pipeName.Contains(vp)) { isKnownVulnerable = true; break; }

                    if (!isKnownVulnerable) continue;

                    // Check if we can open the pipe for reading (indicates permissive ACL)
                    bool accessible = false;
                    try
                    {
                        using var fs = new FileStream(pipePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1, FileOptions.None);
                        accessible = true;
                    }
                    catch { }

                    if (!accessible) continue;

                    string nid = graph.NewId("pipe", pipeName);
                    graph.AddNode(nid, new[] { "PHNamedPipe" }, new Dictionary<string, object>
                    {
                        { "name", $"PIPE:{pipeName}@{graph.Hostname}" },
                        { "pipe_name", pipeName },
                        { "pipe_path", pipePath },
                        { "hostname", graph.Hostname }
                    });

                    graph.AddEdge(currentUserId, nid, "PHCanImpersonatePipe",
                        new Dictionary<string, object>
                        {
                            { "mitre", "T1134.001" },
                            { "technique", "ImpersonateNamedPipeClient → SYSTEM token" }
                        });
                    graph.AddEdge(nid, systemNodeId, "PHRunsAs");

                    graph.AddFinding("NamedPipe", "HIGH",
                        $"Accessible SYSTEM-owned pipe: \\\\.\\ pipe\\{pipeName}",
                        "Connect to pipe and call ImpersonateNamedPipeClient to obtain SYSTEM token. Tools: PrintSpoofer, RoguePotato");

                    Logger.Status($"Accessible SYSTEM pipe: {pipeName}", "finding");
                    count++;
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Error in NamedPipes: {ex.Message}", "warn");
            }

            Logger.Status($"Found {count} potentially impersonatable pipe(s)", count > 0 ? "finding" : "info");
        }

        // ── CHECK 26: WMI Event Subscriptions ─────────────────────
        private void CheckWMISubscriptions(GraphBuilder graph)
        {
            Logger.Status("Checking WMI event subscriptions...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string systemNodeId = graph.NewId("target", "SYSTEM");

            try
            {
                // Use PowerShell to query WMI consumers (wmic.exe is removed in Windows 11 23H2+)
                var proc = new System.Diagnostics.Process
                {
                    StartInfo = new System.Diagnostics.ProcessStartInfo
                    {
                        FileName = "powershell.exe",
                        Arguments = "-NoProfile -NonInteractive -Command " +
                            "\"Get-WMIObject -Namespace 'root\\subscription' -Class __EventConsumer -EA SilentlyContinue | " +
                            "Select-Object Name,CommandLineTemplate,ScriptFileName | " +
                            "ForEach-Object { \\\"Name=$($_.Name)`nCommandLineTemplate=$($_.CommandLineTemplate)`nScriptFileName=$($_.ScriptFileName)`n\\\" }\"",
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    }
                };
                proc.Start();
                string output = proc.StandardOutput.ReadToEnd();
                proc.WaitForExit();

                if (string.IsNullOrEmpty(output) || output.Contains("No Instance(s) Available")) return;

                // Parse blocks separated by blank lines
                string[] blocks = Regex.Split(output, @"\r?\n\r?\n");
                foreach (string block in blocks)
                {
                    if (string.IsNullOrWhiteSpace(block)) continue;

                    string name = Regex.Match(block, @"Name=(.+)").Groups[1].Value.Trim();
                    string cmdLine = Regex.Match(block, @"CommandLineTemplate=(.+)").Groups[1].Value.Trim();
                    string scriptFile = Regex.Match(block, @"ScriptFileName=(.+)").Groups[1].Value.Trim();

                    string targetPath = null;
                    if (!string.IsNullOrEmpty(cmdLine))
                    {
                        var m = Regex.Match(cmdLine, @"([A-Za-z]:\\[^\s""]+\.exe)", RegexOptions.IgnoreCase);
                        if (m.Success) targetPath = m.Groups[1].Value;
                    }
                    if (targetPath == null && !string.IsNullOrEmpty(scriptFile) && File.Exists(scriptFile))
                        targetPath = scriptFile;

                    if (targetPath == null || !File.Exists(targetPath)) continue;
                    if (!AclHelpers.TestWritableAcl(targetPath)) continue;

                    string nid = graph.NewId("wmi", name);
                    graph.AddNode(nid, new[] { "PHWMISubscription" }, new Dictionary<string, object>
                    {
                        { "name", $"WMI:{name}@{graph.Hostname}" },
                        { "consumer_name", name },
                        { "command_line", cmdLine },
                        { "script_file", scriptFile },
                        { "writable_path", targetPath },
                        { "hostname", graph.Hostname }
                    });

                    graph.AddEdge(currentUserId, nid, "PHCanModifyWMI",
                        new Dictionary<string, object>
                        {
                            { "mitre", "T1546.003" },
                            { "writable_path", targetPath }
                        });
                    graph.AddEdge(nid, systemNodeId, "PHRunsAs");

                    graph.AddFinding("WMISubscription", "HIGH",
                        $"WMI consumer '{name}' has writable binary/script: {targetPath}",
                        $"Replace {targetPath} with payload. WMI subscription will execute it as SYSTEM when event fires.");

                    Logger.Status($"Writable WMI consumer: {name} -> {targetPath}", "finding");
                    count++;
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Error in WMISubscriptions: {ex.Message}", "warn");
            }

            Logger.Status($"Found {count} vulnerable WMI subscription(s)", count > 0 ? "finding" : "info");
        }

        // ── CHECK 27: WebClient Relay ──────────────────────────────
        private void CheckWebClientRelay(GraphBuilder graph)
        {
            Logger.Status("Checking WebClient relay potential...", "info");
            try
            {
                bool webClientPresent = false;

                // Check if WebClient service exists and is not disabled
                using (var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Services\WebClient"))
                {
                    if (key != null)
                    {
                        int start = (int?)key.GetValue("Start") ?? 4;
                        webClientPresent = start <= 3; // not Disabled (4)
                    }
                }

                if (!webClientPresent) return;

                // Check if domain-joined
                string domain = System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties().DomainName;
                bool isDomainJoined = !string.IsNullOrEmpty(domain) &&
                                      !domain.Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase);

                // Check LDAP signing configuration
                int ldapSigning = (int?)Microsoft.Win32.Registry.GetValue(
                    @"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\LDAP",
                    "LDAPClientIntegrity", 1) ?? 1;
                // 2 = Required (safer), 1 = negotiate, 0 = none
                string severity = ldapSigning >= 2 ? "MEDIUM" : "HIGH";

                string nid = graph.NewId("webclient", "WebClientRelay");
                string currentUserId = graph.NewId("user", Environment.UserName);
                string systemNodeId = graph.NewId("target", "SYSTEM");

                graph.AddNode(nid, new[] { "PHWebClientRelay" }, new Dictionary<string, object>
                {
                    { "name", $"WEBCLIENT:Relay@{graph.Hostname}" },
                    { "webclient_start_type", webClientPresent ? "enabled" : "disabled" },
                    { "domain_joined", isDomainJoined },
                    { "ldap_signing", ldapSigning },
                    { "hostname", graph.Hostname }
                });

                graph.AddEdge(currentUserId, nid, "PHCanRelayWebClient",
                    new Dictionary<string, object>
                    {
                        { "mitre", "T1187" },
                        { "technique", "WebClient → NTLM relay → DC LDAP → RBCD/Shadow Credentials → S4U2Self → SYSTEM" }
                    });
                graph.AddEdge(nid, systemNodeId, "PHEscalatesTo");

                graph.AddFinding("WebClientRelay", severity,
                    $"WebClient service present (LDAP signing level: {ldapSigning})" +
                    (isDomainJoined ? $" — domain joined to {domain}" : " — not domain joined"),
                    "Trigger WebClient via SearchConnector, coerce machine auth via HTTP to localhost, relay to DC LDAP. Tools: DavRelayUp, KrbRelayUp, WebClientRelayUp");

                Logger.Status($"WebClient relay opportunity (LDAP signing: {ldapSigning})", "finding");
            }
            catch (Exception ex)
            {
                Logger.Status($"Error in WebClientRelay: {ex.Message}", "warn");
            }
        }
    }
}
