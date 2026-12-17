using System;
using System.Collections.Generic;
using Microsoft.Win32;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    public class SecurityAuditCollector : ICollector
    {
        public string Name => "SecurityAudit";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Running Security Configuration Audit...");

            AuditLsaProtection(graph);
            AuditCredentialGuard(graph);
            AuditWDigest(graph);
            AuditLaps(graph);
            AuditUacSettings(graph);
        }

        private void AuditLsaProtection(GraphBuilder graph)
        {
            try
            {
                using (var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\LSA"))
                {
                    if (key == null) return;

                    object ppl = key.GetValue("RunAsPPL");
                    int pplValue = ppl != null ? Convert.ToInt32(ppl) : -1;

                    string status = pplValue switch
                    {
                        2 => "Enabled without UEFI Lock",
                        1 => "Enabled with UEFI Lock",
                        0 => "Disabled (LSASS dumping possible)",
                        _ => "Not configured (Default: Disabled)"
                    };

                    bool vulnerable = pplValue <= 0;
                    if (vulnerable)
                    {
                        graph.AddFinding("LSA Protection Disabled", "HIGH", 
                            "LSA Protection (RunAsPPL) is disabled, allowing administrative users to dump LSASS memory.",
                            "Use mimikatz 'sekurlsa::logonpasswords' or 'procdump' to extract credentials.");
                    }

                    graph.AddNode(graph.NewId("config", "LSAProtection"), new[] { "PHRegistryMisconfig" }, new Dictionary<string, object>
                    {
                        { "name", "LSA Protection" },
                        { "status", status },
                        { "vulnerable", vulnerable }
                    });
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Error auditing LSA: {ex.Message}", "error");
            }
        }

        private void AuditCredentialGuard(GraphBuilder graph)
        {
            try
            {
                using (var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\LSA"))
                {
                    if (key == null) return;

                    object flags = key.GetValue("LsaCfgFlags");
                    int flagsValue = flags != null ? Convert.ToInt32(flags) : -1;

                    string status = flagsValue switch
                    {
                        2 => "Enabled without UEFI Lock",
                        1 => "Enabled with UEFI Lock",
                        0 => "Disabled",
                        _ => "Not configured"
                    };

                    if (flagsValue <= 0)
                    {
                        graph.AddFinding("Credential Guard Disabled", "MEDIUM", 
                            "Windows Credential Guard is not enabled, which increases the risk of credential theft.",
                            "Enable Credential Guard via GPO or registry.");
                    }

                    graph.AddNode(graph.NewId("config", "CredentialGuard"), new[] { "PHRegistryMisconfig" }, new Dictionary<string, object>
                    {
                        { "name", "Credential Guard" },
                        { "status", status },
                        { "vulnerable", flagsValue <= 0 }
                    });
                }
            }
            catch { }
        }

        private void AuditWDigest(GraphBuilder graph)
        {
            try
            {
                using (var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"))
                {
                    if (key == null) return;

                    object useLogonCred = key.GetValue("UseLogonCredential");
                    int val = useLogonCred != null ? Convert.ToInt32(useLogonCred) : 0;

                    if (val == 1)
                    {
                        graph.AddFinding("WDigest Plaintext Credentials", "CRITICAL", 
                            "WDigest is configured to store plaintext credentials in memory.",
                            "Mimikatz can extract cleartext passwords from LSASS memory.");

                        graph.AddNode(graph.NewId("config", "WDigest"), new[] { "PHRegistryMisconfig" }, new Dictionary<string, object>
                        {
                            { "name", "WDigest Settings" },
                            { "status", "Plaintext storage enabled" },
                            { "vulnerable", true }
                        });
                    }
                }
            }
            catch { }
        }

        private void AuditLaps(GraphBuilder graph)
        {
            try
            {
                bool dllFound = System.IO.File.Exists(@"C:\Program Files\LAPS\CSE\Admpwd.dll") || 
                               System.IO.File.Exists(@"C:\Program Files (x86)\LAPS\CSE\Admpwd.dll");

                bool regEnabled = false;
                using (var key = Registry.LocalMachine.OpenSubKey(@"Software\Policies\Microsoft Services\AdmPwd"))
                {
                    if (key != null)
                    {
                        object val = key.GetValue("AdmPwdEnabled");
                        regEnabled = val != null && Convert.ToInt32(val) == 1;
                    }
                }

                if (!dllFound && !regEnabled)
                {
                    graph.AddFinding("LAPS Not Detected", "MEDIUM", 
                        "Local Administrator Password Solution (LAPS) is not detected. Local admin passwords might be static across the fleet.",
                        "Deploy Microsoft LAPS to randomize local administrator passwords.");
                }
            }
            catch { }
        }

        private void AuditUacSettings(GraphBuilder graph)
        {
            try
            {
                using (var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"))
                {
                    if (key == null) return;

                    int enableLua = Convert.ToInt32(key.GetValue("EnableLUA", 0));
                    int consentPrompt = Convert.ToInt32(key.GetValue("ConsentPromptBehaviorAdmin", 0));

                    if (enableLua == 0)
                    {
                        graph.AddFinding("UAC Disabled", "HIGH", "User Account Control is completely disabled.", "Privilege escalation is trivial.");
                    }
                    else if (consentPrompt == 0)
                    {
                        graph.AddFinding("UAC No Prompt for Admins", "MEDIUM", "UAC is enabled but won't prompt admins for elevation.", "Silent elevation is possible.");
                    }
                }
            }
            catch { }
        }
    }
}
