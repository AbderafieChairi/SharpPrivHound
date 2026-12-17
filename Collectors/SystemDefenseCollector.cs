using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Reflection;
using Microsoft.Win32;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    public class SystemDefenseCollector : ICollector
    {
        public string Name => "SystemDefense";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Checking system, audit, NTLM, PowerShell, Defender, and Sysmon...", "info");
            int count = 0;
            count += CheckAuditPolicy(graph);
            count += CheckNtlmAndLdap(graph);
            count += CheckPowerShell(graph);
            count += CheckDefender(graph);
            count += CheckSysmon(graph);
            count += CheckEnvironment(graph);
            count += CheckInstalledAppsAndUpdates(graph);
            count += CheckPrinterAndDrivers(graph);

            Logger.Status($"Found {count} system/defense inventory item(s)",
                count > 0 ? "finding" : "info");
        }

        private int CheckAuditPolicy(GraphBuilder graph)
        {
            int count = 0;
            var categories = RunCommand("auditpol", "/get /category:*");
            if (categories.Count == 0) return 0;

            string currentUserId = graph.NewId("user", Environment.UserName);
            foreach (string category in categories)
            {
                if (category.Trim().Length < 5 ||
                    category.IndexOf("Category", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    category.IndexOf("Subcategory", StringComparison.OrdinalIgnoreCase) >= 0)
                    continue;

                string nodeId = graph.NewId("audit", category.Trim());
                graph.AddNode(nodeId, new[] { "PHAuditPolicy" },
                    new Dictionary<string, object>
                    {
                        { "name", $"AUDIT:{category.Trim()}@{graph.Hostname}" },
                        { "audit_policy", category.Trim() },
                        { "hostname", graph.Hostname }
                    });
                graph.AddEdge(currentUserId, nodeId, "PHCanObserveAuditPolicy");
                count++;
                if (count >= 300) break;
            }
            return count;
        }

        private int CheckNtlmAndLdap(GraphBuilder graph)
        {
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            int lmLevel = ReadDword(
                @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa",
                "LmCompatibilityLevel", -1);
            int ldapSigning = ReadDword(
                @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LDAP",
                "LDAPClientIntegrity", -1);

            if (lmLevel >= 0)
            {
                count += AddRegistryFinding(graph, currentUserId, "NTLMPolicy",
                    "LmCompatibilityLevel", lmLevel.ToString(),
                    lmLevel < 3 ? "MEDIUM" : "INFO");
            }
            if (ldapSigning >= 0)
            {
                count += AddRegistryFinding(graph, currentUserId, "LDAPSigning",
                    "LDAPClientIntegrity", ldapSigning.ToString(),
                    ldapSigning >= 2 ? "INFO" : "MEDIUM");
            }
            return count;
        }

        private int CheckPowerShell(GraphBuilder graph)
        {
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string[] policyKeys =
            {
                @"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription",
                @"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging",
                @"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
            };
            foreach (string keyPath in policyKeys)
            {
                using (RegistryKey key = RegistryKey.OpenBaseKey(
                    RegistryHive.LocalMachine, RegistryView.Registry64)
                    .OpenSubKey(keyPath.Substring("HKEY_LOCAL_MACHINE\\".Length)))
                {
                    if (key == null) continue;
                    foreach (string name in key.GetValueNames())
                    {
                        object value = key.GetValue(name);
                        count += AddRegistryFinding(graph, currentUserId, "PowerShellLogging",
                            name, value?.ToString() ?? "", "LOW");
                    }
                }
            }

            string executionPolicy = RunCommand("powershell.exe",
                "-NoProfile -NonInteractive -Command \"Get-ExecutionPolicy -List | Out-String\"")
                .Count == 0 ? null : string.Join(" | ", RunCommand("powershell.exe",
                    "-NoProfile -NonInteractive -Command \"Get-ExecutionPolicy -List | Out-String\""));
            if (!string.IsNullOrEmpty(executionPolicy))
            {
                count += AddTextFinding(graph, currentUserId, "PowerShellPolicy",
                    "ExecutionPolicy", executionPolicy, "INFO");
            }
            return count;
        }

        private int CheckDefender(GraphBuilder graph)
        {
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);

            using (RegistryKey exclusions = RegistryKey.OpenBaseKey(
                RegistryHive.LocalMachine, RegistryView.Registry64)
                .OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Exclusions"))
            {
                if (exclusions != null)
                {
                    foreach (string childName in exclusions.GetSubKeyNames())
                    {
                        using (RegistryKey child = exclusions.OpenSubKey(childName))
                        {
                            if (child == null) continue;
                            foreach (string name in child.GetValueNames())
                            {
                                count += AddRegistryFinding(graph, currentUserId,
                                    "DefenderExclusion", childName + ":" + name,
                                    child.GetValue(name)?.ToString() ?? "", "MEDIUM");
                            }
                        }
                    }
                }
            }

            using (RegistryKey service = Registry.LocalMachine.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Services\WinDefend"))
            {
                if (service != null)
                {
                    count += AddRegistryFinding(graph, currentUserId, "DefenderService",
                        "WinDefend", service.GetValue("Start")?.ToString() ?? "", "INFO");
                }
            }
            return count;
        }

        private int CheckSysmon(GraphBuilder graph)
        {
            int count = 0;
            try
            {
                using (RegistryKey services = Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Services"))
                {
                    if (services == null) return 0;
                    foreach (string name in services.GetSubKeyNames())
                    {
                        if (!name.StartsWith("Sysmon", StringComparison.OrdinalIgnoreCase))
                            continue;
                        using (RegistryKey sysmon = services.OpenSubKey(name))
                        {
                            string image = sysmon?.GetValue("ImagePath")?.ToString();
                            count += AddTextFinding(graph,
                                graph.NewId("user", Environment.UserName),
                                "Sysmon", name, image ?? "installed", "INFO");
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Sysmon inventory error: {ex.Message}", "warn");
            }
            return count;
        }

        private int CheckEnvironment(GraphBuilder graph)
        {
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            foreach (System.Collections.DictionaryEntry variable
                in Environment.GetEnvironmentVariables(
                    EnvironmentVariableTarget.Machine))
            {
                string name = variable.Key?.ToString();
                if (name == null) continue;
                count += AddTextFinding(graph, currentUserId, "EnvironmentVariable",
                    name, variable.Value?.ToString() ?? "", "INFO");
                if (count >= 200) break;
            }
            return count;
        }

        private int CheckInstalledAppsAndUpdates(GraphBuilder graph)
        {
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            string[] uninstallKeys =
            {
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
            };

            foreach (string uninstallKey in uninstallKeys)
            {
                using (RegistryKey key = RegistryKey.OpenBaseKey(
                    RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(uninstallKey))
                {
                    if (key == null) continue;
                    foreach (string subKeyName in key.GetSubKeyNames())
                    {
                        using (RegistryKey app = key.OpenSubKey(subKeyName))
                        {
                            if (app == null) continue;
                            string displayName = app.GetValue("DisplayName")?.ToString();
                            if (string.IsNullOrEmpty(displayName)) continue;
                            count += AddTextFinding(graph, currentUserId, "InstalledApp",
                                displayName,
                                app.GetValue("DisplayVersion")?.ToString() ?? "",
                                "INFO");
                            if (count >= 500) return count;
                        }
                    }
                }
            }

            string qfeRoot = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages";
            using (RegistryKey qfe = RegistryKey.OpenBaseKey(
                RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(qfeRoot))
            {
                if (qfe == null) return count;
            }
            return count;
        }

        private int CheckPrinterAndDrivers(GraphBuilder graph)
        {
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            try
            {
                using (ManagementObjectSearcher printers =
                    new ManagementObjectSearcher(@"root\cimv2",
                        "SELECT Name, DriverName, PortName FROM Win32_Printer"))
                {
                    foreach (ManagementObject printer in printers.Get())
                    {
                        count += AddTextFinding(graph, currentUserId, "Printer",
                            printer["Name"]?.ToString() ?? "Unknown",
                            printer["DriverName"]?.ToString() ?? "", "INFO");
                    }
                }

                using (ManagementObjectSearcher drivers =
                    new ManagementObjectSearcher(@"root\cimv2",
                        "SELECT DeviceName, DriverProviderName, IsSigned FROM Win32_PnPSignedDriver"))
                {
                    foreach (ManagementObject driver in drivers.Get())
                    {
                        bool signed = Convert.ToBoolean(driver["IsSigned"] ?? false);
                        if (signed) continue;
                        count += AddTextFinding(graph, currentUserId, "UnsignedDriver",
                            driver["DeviceName"]?.ToString() ?? "Unknown",
                            driver["DriverProviderName"]?.ToString() ?? "", "MEDIUM");
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Printer/driver inventory error: {ex.Message}", "warn");
            }
            return count;
        }

        private int AddRegistryFinding(GraphBuilder graph, string currentUserId,
            string category, string name, string value, string severity)
        {
            string nodeId = graph.NewId("config", $"{category}|{name}|{value}");
            graph.AddNode(nodeId, new[] { "PHSystemConfiguration" },
                new Dictionary<string, object>
                {
                    { "name", $"CONFIG:{category}:{name}@{graph.Hostname}" },
                    { "category", category },
                    { "setting", name },
                    { "value", value },
                    { "hostname", graph.Hostname }
                });
            graph.AddEdge(currentUserId, nodeId, "PHHasConfiguration",
                new Dictionary<string, object>
                {
                    { "category", category }
                });
            graph.AddFinding(category, severity,
                $"{category}: {name}={value}",
                "Review the setting in the system security context.");
            return 1;
        }

        private int AddTextFinding(GraphBuilder graph, string currentUserId,
            string category, string name, string value, string severity)
        {
            string nodeId = graph.NewId("config", $"{category}|{name}|{value}");
            graph.AddNode(nodeId, new[] { "PHSystemConfiguration" },
                new Dictionary<string, object>
                {
                    { "name", $"CONFIG:{category}:{name}@{graph.Hostname}" },
                    { "category", category },
                    { "setting", name },
                    { "value", value },
                    { "hostname", graph.Hostname }
                });
            graph.AddEdge(currentUserId, nodeId, "PHCanObserveConfiguration");
            if (!severity.Equals("INFO", StringComparison.OrdinalIgnoreCase))
            {
                graph.AddFinding(category, severity,
                    $"{category}: {name}",
                    "Review the finding in the target security context.");
            }
            return 1;
        }

        private static int ReadDword(string keyPath, string valueName, int fallback)
        {
            try
            {
                object value = Registry.GetValue(keyPath, valueName, fallback);
                return value is int ? (int)value : fallback;
            }
            catch
            {
                return fallback;
            }
        }

        private static List<string> RunCommand(string fileName, string arguments)
        {
            var lines = new List<string>();
            try
            {
                var process = new Process
                {
                    StartInfo = new ProcessStartInfo
                    {
                        FileName = fileName,
                        Arguments = arguments,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    }
                };
                process.Start();
                lines.AddRange((process.StandardOutput.ReadToEnd() ?? "").Split(
                    new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries));
                process.WaitForExit(15000);
            }
            catch { }
            return lines;
        }
    }
}
