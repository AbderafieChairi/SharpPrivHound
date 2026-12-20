using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using Microsoft.Win32;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    public class AppCredentialCollector : ICollector
    {
        public string Name => "AppCredential";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Harvesting Application Credentials...");

            CheckRdcMan(graph);
            CheckVnc(graph);
            CheckSnmp(graph);
            CheckOpenVpn(graph);
            CheckStickyNotes(graph);
            CheckWinlogonAutoLogon(graph);
            CheckPuttySessions(graph);
        }

        private void CheckRdcMan(GraphBuilder graph)
        {
            try
            {
                string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), 
                    @"Microsoft\Remote Desktop Connection Manager\RDCMan.settings");

                if (File.Exists(path))
                {
                    Logger.Status("RDCMan Settings Found!", "success");
                    graph.AddFinding("RDCMan Settings Found", "MEDIUM", 
                        $"Remote Desktop Connection Manager settings found at {path}",
                        "RDCMan files often contain encrypted credentials that can be decrypted if the user's master key is obtained.");

                    graph.AddNode(graph.NewId("app", "RDCMan"), new[] { "PHStoredCredential" }, new Dictionary<string, object>
                    {
                        { "name", "RDCMan Settings" },
                        { "path", path }
                    });
                }
            }
            catch (Exception ex)
            {
                graph.AddDiagnostic(Name, "CheckRdcMan",
                    Logger.ClassifyException(ex), "WARN",
                    Logger.SafeExceptionMessage(ex),
                    @"%LOCALAPPDATA%\Microsoft\Remote Desktop Connection Manager\RDCMan.settings");
            }
        }

        private void CheckVnc(GraphBuilder graph)
        {
            try
            {
                // WinVNC
                using (var key = Registry.CurrentUser.OpenSubKey(@"Software\ORL\WinVNC3\Password"))
                {
                    if (key != null)
                    {
                        Logger.Status("WinVNC Password found in Registry!", "success");
                        graph.AddFinding("WinVNC Password Found", "HIGH", "WinVNC password found in HKCU registry.", "VNC passwords use weak encryption.");
                        graph.AddNode(graph.NewId("app", "WinVNC"), new[] { "PHStoredCredential" }, new Dictionary<string, object> { { "name", "WinVNC Password" } });
                    }
                }

                // RealVNC 4
                using (var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\RealVNC\WinVNC4"))
                {
                    object password = key?.GetValue("password");
                    if (password != null)
                    {
                        string encodedPassword = ConvertValueToString(password);
                        if (!string.IsNullOrEmpty(encodedPassword))
                        {
                            string credentialId = graph.NewId("app", "RealVNC_WinVNC4");
                            var properties = new Dictionary<string, object>
                            {
                                { "name", "RealVNC WinVNC4 password" },
                                { "source", "HKLM\\SOFTWARE\\RealVNC\\WinVNC4" },
                                { "hostname", graph.Hostname }
                            };
                            EvidenceProperties.Add(properties, true, true, false, false, false);
                            graph.AddNode(credentialId, new[] { "PHStoredCredential" }, properties);
                            graph.AddExtractedCredential(new Dictionary<string, string>
                            {
                                { "source", "RealVNC" },
                                { "username", "vnc" },
                                { "password", encodedPassword },
                                { "nodeId", credentialId }
                            });
                            graph.AddFinding("RealVNC Password Found", "HIGH",
                                "RealVNC WinVNC4 password found in HKLM registry.",
                                "Decrypt or recover the password using an authorized VNC password recovery method.");
                        }
                    }
                }

                // TightVNC
                using (var key = Registry.CurrentUser.OpenSubKey(@"Software\TightVNC\Server"))
                {
                    if (key != null && key.GetValue("Password") != null)
                    {
                        Logger.Status("TightVNC Password found in Registry!", "success");
                        graph.AddFinding("TightVNC Password Found", "HIGH", "TightVNC server password found in HKCU registry.", "VNC passwords use weak encryption.");
                        graph.AddNode(graph.NewId("app", "TightVNC"), new[] { "PHStoredCredential" }, new Dictionary<string, object> { { "name", "TightVNC Password" } });
                    }
                }

                using (var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\TightVNC\Server"))
                {
                    object password = key?.GetValue("Password");
                    if (password != null)
                    {
                        string credentialId = graph.NewId("app", "TightVNC_Server_HKLM");
                        var properties = new Dictionary<string, object>
                        {
                            { "name", "TightVNC server password" },
                            { "source", "HKLM\\SOFTWARE\\TightVNC\\Server" },
                            { "hostname", graph.Hostname }
                        };
                        EvidenceProperties.Add(properties, true, true, false, false, false);
                        graph.AddNode(credentialId, new[] { "PHStoredCredential" }, properties);
                        graph.AddExtractedCredential(new Dictionary<string, string>
                        {
                            { "source", "TightVNC" },
                            { "username", "vnc" },
                            { "password", ConvertValueToString(password) },
                            { "nodeId", credentialId }
                        });
                        graph.AddFinding("TightVNC Password Found", "HIGH",
                            "TightVNC server password found in HKLM registry.",
                            "VNC passwords use weak encryption.");
                    }
                }
            }
            catch (Exception ex)
            {
                graph.AddDiagnostic(Name, "CheckVnc",
                    Logger.ClassifyException(ex), "WARN",
                    Logger.SafeExceptionMessage(ex),
                    @"HKCU\Software\ORL\WinVNC3\Password");
            }
        }

        private void CheckSnmp(GraphBuilder graph)
        {
            try
            {
                using (var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities"))
                {
                    if (key != null)
                    {
                        string[] communities = key.GetValueNames();
                        foreach (string community in communities)
                        {
                            string communityId = graph.NewId("app", $"SNMP_{community}");
                            var properties = new Dictionary<string, object>
                            {
                                { "name", $"SNMP Community: {community}" },
                                { "permission", key.GetValue(community) },
                                { "source", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\SNMP\\Parameters\\ValidCommunities" },
                                { "hostname", graph.Hostname }
                            };
                            EvidenceProperties.Add(properties, true, true, false, false, true);
                            graph.AddNode(communityId, new[] { "PHStoredCredential" }, properties);
                            graph.AddExtractedCredential(new Dictionary<string, string>
                            {
                                { "source", "SNMP" },
                                { "username", community },
                                { "password", community },
                                { "nodeId", communityId }
                            });
                            graph.AddFinding("SNMP Community Found", "HIGH",
                                $"SNMP community string found: {community}",
                                "Use the community string to review SNMP-readable device configuration.");
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                graph.AddDiagnostic(Name, "CheckSnmp",
                    Logger.ClassifyException(ex), "WARN",
                    Logger.SafeExceptionMessage(ex),
                    @"HKLM\SYSTEM\CurrentControlSet\Services\SNMP");
            }
        }

        private void CheckWinlogonAutoLogon(GraphBuilder graph)
        {
            try
            {
                RegistryView view = Environment.Is64BitOperatingSystem
                    ? RegistryView.Registry64
                    : RegistryView.Registry32;

                using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                using (var key = baseKey.OpenSubKey(
                    @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"))
                {
                    if (key == null) return;

                    string autoAdmin = key.GetValue("AutoAdminLogon")?.ToString();
                    string userName = key.GetValue("DefaultUserName")?.ToString();
                    string domain = key.GetValue("DefaultDomainName")?.ToString();
                    string password = key.GetValue("DefaultPassword")?.ToString();
                    string altPassword = key.GetValue("AltDefaultPassword")?.ToString();
                    string selectedPassword = !string.IsNullOrEmpty(password) ? password : altPassword;
                    string account = !string.IsNullOrEmpty(domain) && !string.IsNullOrEmpty(userName)
                        ? domain + "\\" + userName
                        : userName;

                    if (string.IsNullOrEmpty(account) &&
                        string.IsNullOrEmpty(selectedPassword) &&
                        autoAdmin != "1")
                        return;

                    string credentialId = graph.NewId("app",
                        $"Winlogon_{account}_{autoAdmin}");
                    var properties = new Dictionary<string, object>
                    {
                        { "name", $"Winlogon autologon: {account}" },
                        { "source", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" },
                        { "username", account },
                        { "auto_admin_logon", autoAdmin },
                        { "credential_recovered", !string.IsNullOrEmpty(selectedPassword) },
                        { "hostname", graph.Hostname }
                    };
                    EvidenceProperties.Add(properties,
                        !string.IsNullOrEmpty(selectedPassword),
                        autoAdmin == "1",
                        false,
                        false,
                        autoAdmin == "1" && string.IsNullOrEmpty(selectedPassword));
                    graph.AddNode(credentialId, new[] { "PHStoredCredential" }, properties);

                    if (!string.IsNullOrEmpty(selectedPassword))
                    {
                        graph.AddExtractedCredential(new Dictionary<string, string>
                        {
                            { "source", "Winlogon" },
                            { "username", account },
                            { "password", selectedPassword },
                            { "nodeId", credentialId }
                        });
                        graph.AddFinding("Winlogon AutoLogon Password", "CRITICAL",
                            $"Plaintext Winlogon AutoLogon password found for {account}",
                            "Validate the account through an authorized login path.");
                    }
                    else if (autoAdmin == "1")
                    {
                        graph.AddFinding("Winlogon AutoLogon Enabled", "MEDIUM",
                            $"AutoAdminLogon is enabled for {account}, but no plaintext password was readable",
                            "Credentials may be stored by LSA or another configured mechanism.");
                    }
                }
            }
            catch (Exception ex)
            {
                graph.AddDiagnostic(Name, "CheckWinlogonAutoLogon",
                    Logger.ClassifyException(ex), "WARN",
                    Logger.SafeExceptionMessage(ex),
                    @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon");
            }
        }

        private void CheckPuttySessions(GraphBuilder graph)
        {
            try
            {
                using (var baseKey = RegistryKey.OpenBaseKey(
                    RegistryHive.CurrentUser, RegistryView.Default))
                using (var sessions = baseKey.OpenSubKey(
                    @"Software\SimonTatham\PuTTY\Sessions"))
                {
                    if (sessions == null) return;

                    foreach (string sessionName in sessions.GetSubKeyNames())
                    {
                        using (var session = sessions.OpenSubKey(sessionName))
                        {
                            if (session == null) continue;

                            string host = session.GetValue("HostName")?.ToString();
                            string user = session.GetValue("UserName")?.ToString();
                            string proxyPassword = session.GetValue("ProxyPassword")?.ToString();
                            string publicKey = session.GetValue("PublicKeyFile")?.ToString();
                            if (string.IsNullOrEmpty(proxyPassword) &&
                                string.IsNullOrEmpty(publicKey) &&
                                string.IsNullOrEmpty(host))
                                continue;

                            string credentialId = graph.NewId("app",
                                $"PuTTY_{sessionName}_{host}_{user}");
                            graph.AddNode(credentialId, new[] { "PHStoredCredential" },
                                new Dictionary<string, object>
                                {
                                    { "name", $"PuTTY session: {sessionName}" },
                                    { "source", "HKCU\\Software\\SimonTatham\\PuTTY\\Sessions" },
                                    { "session", sessionName },
                                    { "host", host },
                                    { "username", user },
                                    { "public_key", publicKey },
                                    { "hostname", graph.Hostname }
                                });

                            if (!string.IsNullOrEmpty(proxyPassword))
                            {
                                graph.AddExtractedCredential(new Dictionary<string, string>
                                {
                                    { "source", "PuTTY" },
                                    { "username", user },
                                    { "password", proxyPassword },
                                    { "host", host },
                                    { "nodeId", credentialId }
                                });
                                graph.AddFinding("PuTTY Proxy Password", "HIGH",
                                    $"PuTTY session '{sessionName}' contains a proxy password",
                                    "Validate the proxy credentials through an authorized login path.");
                            }
                            else
                            {
                                graph.AddFinding("PuTTY Session Found", "MEDIUM",
                                    $"PuTTY session found: {sessionName} ({user}@{host})",
                                    "Review the session host, username, and public-key settings.");
                            }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                graph.AddDiagnostic(Name, "CheckPuttySessions",
                    Logger.ClassifyException(ex), "WARN",
                    Logger.SafeExceptionMessage(ex),
                    @"HKCU\Software\SimonTatham\PuTTY\Sessions");
            }
        }

        private static string ConvertValueToString(object value)
        {
            byte[] bytes = value as byte[];
            if (bytes != null)
                return Convert.ToBase64String(bytes);
            return value?.ToString();
        }

        private void CheckOpenVpn(GraphBuilder graph)
        {
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(@"Software\OpenVPN-GUI\configs"))
                {
                    if (key == null) return;
                    
                    string[] configs = key.GetSubKeyNames();
                    foreach (string config in configs)
                    {
                        using (var subKey = key.OpenSubKey(config))
                        {
                            if (subKey == null) continue;
                            byte[] encryptedData = subKey.GetValue("auth-data") as byte[];
                            byte[] entropy = subKey.GetValue("entropy") as byte[];

                            if (encryptedData != null && entropy != null)
                            {
                                try
                                {
                                    // Entropy in registry usually has a trailing null byte or something winpeace truncates
                                    // but we try the full blob first
                                    byte[] decrypted = CryptoUtils.Unprotect(encryptedData, entropy);
                                    string creds = Encoding.Unicode.GetString(decrypted);

                                    string credentialId = graph.NewId("app", $"OpenVPN_{config}");
                                    graph.AddFinding("OpenVPN Credentials Recovered", "HIGH", $"Recovered credentials from OpenVPN config: {config}", "Stored credentials extracted from DPAPI.");
                                    graph.AddNode(credentialId, new[] { "PHStoredCredential" }, new Dictionary<string, object>
                                    {
                                        { "name", $"OpenVPN: {config}" },
                                        { "source", "OpenVPN-GUI" },
                                        { "config", config },
                                        { "credentials_recovered", true },
                                        { "hostname", graph.Hostname }
                                    });
                                    graph.AddExtractedCredential(new Dictionary<string, string>
                                    {
                                        { "source", "OpenVPN" },
                                        { "username", "" },
                                        { "password", creds },
                                        { "nodeId", credentialId }
                                    });
                                }
                                catch (Exception ex)
                                {
                                    graph.AddDiagnostic(Name, "DecryptOpenVpn",
                                        Logger.ClassifyException(ex), "WARN",
                                        Logger.SafeExceptionMessage(ex),
                                        @"HKCU\Software\OpenVPN-GUI\configs\" + config);
                                }
                            }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                graph.AddDiagnostic(Name, "CheckOpenVpn",
                    Logger.ClassifyException(ex), "WARN",
                    Logger.SafeExceptionMessage(ex),
                    @"HKCU\Software\OpenVPN-GUI\configs");
            }
        }

        private void CheckStickyNotes(GraphBuilder graph)
        {
            try
            {
                string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                string stickyPath = Path.Combine(localAppData, @"Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite");

                if (File.Exists(stickyPath))
                {
                    graph.AddFinding("Sticky Notes Database Found", "MEDIUM", $"Sticky notes database found at {stickyPath}", "Sticky notes often contain plaintext passwords or secrets.");
                    graph.AddNode(graph.NewId("app", "StickyNotes"), new[] { "PHSensitiveFile" }, new Dictionary<string, object>
                    {
                        { "name", "Sticky Notes DB" },
                        { "path", stickyPath }
                    });
                }
            }
            catch (Exception ex)
            {
                graph.AddDiagnostic(Name, "CheckStickyNotes",
                    Logger.ClassifyException(ex), "WARN",
                    Logger.SafeExceptionMessage(ex),
                    @"%LOCALAPPDATA%\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState");
            }
        }
    }
}
