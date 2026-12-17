using System;
using System.Collections.Generic;
using System.Diagnostics;

namespace SharpPrivHound.Utils
{
    /// <summary>
    /// Enumerates enabled local users and flags which ones are "high privilege"
    /// (members of the local Administrators group). Shared by collectors that
    /// need to attribute a finding to specific low-privilege principals.
    /// </summary>
    public static class LocalAccountHelper
    {
        public class LocalUser
        {
            public string Name { get; set; } = "";
            public string SID { get; set; } = "";
            public bool IsAdmin { get; set; }
        }

        public static List<LocalUser> GetLocalUsers()
        {
            var users = new List<LocalUser>();
            try
            {
                string output = RunCapture("powershell.exe",
                    "-NoProfile -ExecutionPolicy Bypass -Command \"Get-LocalUser | Where-Object { $_.Enabled } | Select-Object Name, @{N='SID'; E={$_.SID.Value}} | ConvertTo-Json\"");

                if (string.IsNullOrWhiteSpace(output)) return users;

                object parsed = SimpleJsonParser.Parse(output);
                List<object> items = SimpleJsonParser.AsArray(parsed);
                if (items == null) items = new List<object> { parsed };
                foreach (object item in items)
                {
                    Dictionary<string, object> map = SimpleJsonParser.AsObject(item);
                    if (map == null) continue;
                    string name = SimpleJsonParser.AsString(
                        SimpleJsonParser.Get(map, "Name"));
                    string sid = SimpleJsonParser.AsString(
                        SimpleJsonParser.Get(map, "SID"));
                    if (!string.IsNullOrEmpty(name))
                        users.Add(new LocalUser { Name = name, SID = sid });
                }

                var adminNames = GetAdminMembers();
                foreach (var u in users)
                    if (!string.IsNullOrEmpty(u.Name) && adminNames.Contains(u.Name.ToLower()))
                        u.IsAdmin = true;
            }
            catch (Exception ex)
            {
                Logger.Status($"Error enumerating local users: {ex.Message}", "warn");
            }
            return users;
        }

        private static HashSet<string> GetAdminMembers()
        {
            var admins = new HashSet<string>();
            try
            {
                string output = RunCapture("net.exe", "localgroup Administrators");
                bool sectionFound = false;
                foreach (var line in output.Split('\n'))
                {
                    if (line.Contains("----")) { sectionFound = true; continue; }
                    if (sectionFound && !string.IsNullOrWhiteSpace(line))
                    {
                        if (line.Contains("The command completed")) break;
                        string name = line.Trim();
                        if (name.Contains("\\")) name = name.Substring(name.LastIndexOf('\\') + 1);
                        admins.Add(name.ToLower());
                    }
                }
            }
            catch { }
            return admins;
        }

        private static string RunCapture(string fileName, string arguments)
        {
            var proc = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = fileName,
                    Arguments = arguments,
                    RedirectStandardOutput = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                }
            };
            proc.Start();
            string output = proc.StandardOutput.ReadToEnd();
            proc.WaitForExit();
            return output;
        }

        private class PSUser
        {
            public string Name { get; set; }
            public string SID { get; set; }
        }
    }
}
