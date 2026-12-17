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
            catch { }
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
            }
            catch { }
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
                            graph.AddNode(graph.NewId("app", $"SNMP_{community}"), new[] { "PHStoredCredential" }, new Dictionary<string, object>
                            {
                                { "name", $"SNMP Community: {community}" },
                                { "permission", key.GetValue(community) }
                            });
                        }
                    }
                }
            }
            catch { }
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

                                    graph.AddFinding("OpenVPN Credentials Recovered", "HIGH", $"Recovered credentials from OpenVPN config: {config}", "Stored credentials extracted from DPAPI.");
                                    graph.AddNode(graph.NewId("app", $"OpenVPN_{config}"), new[] { "PHStoredCredential" }, new Dictionary<string, object>
                                    {
                                        { "name", $"OpenVPN: {config}" },
                                        { "credentials", creds }
                                    });
                                }
                                catch { }
                            }
                        }
                    }
                }
            }
            catch { }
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
            catch { }
        }
    }
}
