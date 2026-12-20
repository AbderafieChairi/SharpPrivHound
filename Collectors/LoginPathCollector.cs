using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Security.Principal;
using System.Security.Cryptography;
using System.Text;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    /// <summary>
    /// Check 17: Credential Login Paths
    /// Validates all extracted credentials against discovered local users.
    /// If a credential works for a user, it adds a PHCanLoginAs edge.
    /// </summary>
    public class LoginPathCollector : ICollector
    {
        public string Name => "LoginPaths";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        public void Execute(GraphBuilder graph)
        {
            if (graph.ExtractedCreds.Count == 0)
            {
                Logger.Status("No extracted credentials to validate.", "info");
                return;
            }

            Logger.Status($"Validating {graph.ExtractedCreds.Count} extracted credential(s)...", "info");

            var localUsers = GetLocalUsers();
            if (localUsers.Count == 0)
            {
                Logger.Status("No local users found to test against.", "warn");
                return;
            }

            int count = 0;
            HashSet<string> testedPairs = new HashSet<string>();

            foreach (var cred in graph.ExtractedCreds)
            {
                string password = cred.ContainsKey("password") ? cred["password"] : null;
                if (string.IsNullOrEmpty(password)) continue;

                foreach (var user in localUsers)
                {
                    string pairKey = user.Name + ":" + PasswordFingerprint(password);
                    if (testedPairs.Contains(pairKey)) continue;
                    testedPairs.Add(pairKey);

                    if (TestCredential(user.Name, password))
                    {
                        Logger.Status($"Valid credential found: {user.Name} works with password from {cred["source"]}", "finding");

                        string userNodeId = graph.NewId("user", user.Name);
                        graph.AddNode(userNodeId, new[] { "PHLocalUser" }, new Dictionary<string, object>
                        {
                            { "name", $"USER:{user.Name}@{graph.Hostname}" },
                            { "username", user.Name },
                            { "sid", user.SID },
                            { "is_admin", user.IsAdmin },
                            { "hostname", graph.Hostname }
                        });

                        string sourceNodeId = cred.ContainsKey("nodeId") ? cred["nodeId"] : currentUserId(graph);

                        graph.AddEdge(sourceNodeId, userNodeId, "PHCanLoginAs", new Dictionary<string, object>
                        {
                            { "source", cred["source"] },
                            { "tested", true },
                            { "mitre", "T1078.003" }
                        });

                        if (user.IsAdmin)
                        {
                            string adminNodeId = graph.NewId("target", "LocalAdmin");
                            graph.AddEdge(userNodeId, adminNodeId, "PHMemberOf");
                        }

                        // Store for cross-user privilege escalation collector
                        graph.AddValidatedCredential(new Dictionary<string, string>
                        {
                            { "username", user.Name },
                            { "password", password },
                            { "sid", user.SID },
                            { "nodeId", userNodeId },
                            { "isAdmin", user.IsAdmin.ToString() }
                        });

                        graph.AddFinding("LoginPath", user.IsAdmin ? "CRITICAL" : "HIGH",
                            $"Valid credential for local user '{user.Name}' extracted from {cred["source"]}",
                            $"Use 'runas /user:{user.Name} cmd.exe' with the discovered password.");

                        count++;
                    }
                }
            }

            Logger.Status($"Found {count} valid login path(s).", count > 0 ? "finding" : "info");
        }

        private string currentUserId(GraphBuilder graph)
        {
            return graph.NewId("user", Environment.UserName);
        }

        private static string PasswordFingerprint(string password)
        {
            if (string.IsNullOrEmpty(password)) return "empty";
            using (SHA256 sha = SHA256.Create())
            {
                byte[] bytes = sha.ComputeHash(Encoding.UTF8.GetBytes(password));
                return BitConverter.ToString(bytes).Replace("-", "").Substring(0, 32);
            }
        }

        private bool TestCredential(string username, string password)
        {
            IntPtr token = IntPtr.Zero;
            try
            {
                // LOGON32_LOGON_INTERACTIVE = 2
                // LOGON32_PROVIDER_DEFAULT = 0
                bool success = NativeMethods.LogonUser(username, ".", password, 2, 0, out token);
                return success;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (token != IntPtr.Zero) NativeMethods.CloseHandle(token);
            }
        }

        private List<UserData> GetLocalUsers()
        {
            var users = new List<UserData>();
            try
            {
                var proc = new Process
                {
                    StartInfo = new ProcessStartInfo
                    {
                        FileName = "powershell.exe",
                        Arguments = "-NoProfile -ExecutionPolicy Bypass -Command \"Get-LocalUser | Where-Object { $_.Enabled } | Select-Object Name, @{N='SID'; E={$_.SID.Value}}, Enabled | ConvertTo-Json\"",
                        RedirectStandardOutput = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    }
                };
                proc.Start();
                string output = proc.StandardOutput.ReadToEnd();
                proc.WaitForExit();

                if (string.IsNullOrEmpty(output)) return users;

                object parsed = SimpleJsonParser.Parse(output);
                List<object> items = SimpleJsonParser.AsArray(parsed);
                if (items == null) items = new List<object> { parsed };
                foreach (object item in items)
                {
                    Dictionary<string, object> map = SimpleJsonParser.AsObject(item);
                    if (map == null) continue;
                    var user = new PSUser
                    {
                        Name = SimpleJsonParser.AsString(
                            SimpleJsonParser.Get(map, "Name")),
                        SID = SimpleJsonParser.AsString(
                            SimpleJsonParser.Get(map, "SID"))
                    };
                    if (!string.IsNullOrEmpty(user.Name)) users.Add(MapUser(user));
                }

                // Identify admins
                var adminNames = GetAdminMembers();
                foreach (var u in users)
                {
                    if (adminNames.Contains(u.Name.ToLower()))
                    {
                        u.IsAdmin = true;
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Error enumerating local users: {ex.Message}", "warn");
            }
            return users;
        }

        private HashSet<string> GetAdminMembers()
        {
            var admins = new HashSet<string>();
            try
            {
                var proc = new Process
                {
                    StartInfo = new ProcessStartInfo
                    {
                        FileName = "net.exe",
                        Arguments = "localgroup Administrators",
                        RedirectStandardOutput = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    }
                };
                proc.Start();
                string output = proc.StandardOutput.ReadToEnd();
                proc.WaitForExit();

                bool sectionFound = false;
                foreach (var line in output.Split('\n'))
                {
                    if (line.Contains("----")) { sectionFound = true; continue; }
                    if (sectionFound && !string.IsNullOrWhiteSpace(line))
                    {
                        if (line.Contains("The command completed")) break;
                        string name = line.Trim();
                        // Remove domain prefix if present
                        if (name.Contains("\\")) name = name.Substring(name.LastIndexOf('\\') + 1);
                        admins.Add(name.ToLower());
                    }
                }
            }
            catch { }
            return admins;
        }

        private UserData MapUser(PSUser ps)
        {
            return new UserData
            {
                Name = ps.Name,
                SID = ps.SID,
                IsAdmin = false // Will be set later
            };
        }

        private class UserData
        {
            public string Name { get; set; }
            public string SID { get; set; }
            public bool IsAdmin { get; set; }
        }

        private class PSUser
        {
            public string Name { get; set; }
            public string SID { get; set; }
        }

        private class PSSID
        {
            public string Value { get; set; }
        }
    }
}
