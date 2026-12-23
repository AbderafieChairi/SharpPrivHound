using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Xml;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors.InterestingFiles
{
    public class GPPCollector : ICollector
    {
        public string Name => "GPPPasswords";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Checking for cached GPP passwords...", "info");
            int count = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);

            var results = GetCachedGPPPassword();

            foreach (var info in results)
            {
                string file = info["File"];

                string nid = graph.NewId("gpp", info["IdKey"]);
                graph.AddNode(nid, new[] { "PHGPPPassword" }, new Dictionary<string, object>
                {
                    { "name", $"GPP:{Path.GetFileName(file)}@{graph.Hostname}" },
                    { "file_path", file },
                    { "username", info["UserName"] },
                    { "new_name", info["NewName"] },
                    { "changed", info["Changed"] },
                    { "hostname", graph.Hostname }
                });

                graph.AddEdge(currentUserId, nid, "PHCanReadGPPPassword", new Dictionary<string, object>
                {
                    { "file_path", file },
                    { "username", info["UserName"] },
                    { "mitre", "T1552.006" },
                    { "severity", "HIGH" }
                });

                string severity = info["cPassword"] != "[BLANK]" ? "CRITICAL" : "MEDIUM";
                string desc = info["cPassword"] != "[BLANK]"
                    ? $"GPP password found for '{info["UserName"]}' in {file} (decrypted)"
                    : $"GPP file with cpassword field found in {file} for '{info["UserName"]}'";

                graph.AddFinding("GPPPassword", severity, desc,
                    $"Credentials for '{info["UserName"]}' recoverable from Group Policy Preferences XML");

                graph.AddExtractedCredential(new Dictionary<string, string>
                {
                    { "source", "GPP" },
                    { "file", file },
                    { "username", info["UserName"] },
                    { "password", info["cPassword"] },
                    { "changed", info["Changed"] }
                });

                count++;
            }

            Logger.Status($"Found {count} cached GPP password(s)", count > 0 ? "finding" : "info");
        }

        private List<Dictionary<string, string>> GetCachedGPPPassword()
        {
            var results = new List<Dictionary<string, string>>();

            try
            {
                string allUsers = Environment.GetEnvironmentVariable("ALLUSERSPROFILE");
                if (string.IsNullOrEmpty(allUsers)) return results;

                if (!allUsers.Contains("ProgramData"))
                    allUsers += "\\Application Data";
                allUsers += "\\Microsoft\\Group Policy\\History";

                if (!Directory.Exists(allUsers)) return results;

                var files = new List<string>();
                try
                {
                    foreach (string f in Directory.GetFiles(allUsers, "*.xml", SearchOption.AllDirectories))
                        files.Add(f);
                }
                catch { }

                foreach (string file in files)
                {
                    if (!(file.Contains("Groups.xml") || file.Contains("Services.xml")
                        || file.Contains("Scheduledtasks.xml") || file.Contains("DataSources.xml")
                        || file.Contains("Printers.xml") || file.Contains("Drives.xml")))
                        continue;

                    try
                    {
                        XmlDocument xmlDoc = new XmlDocument();
                        xmlDoc.Load(file);

                        if (!xmlDoc.InnerXml.Contains("cpassword"))
                            continue;

                        var entries = ParseGPPXml(file, xmlDoc);

                        int index = 0;
                        foreach (var entry in entries)
                        {
                            string cPassword = entry["cPassword"];
                            string userName = entry["UserName"];
                            string newName = entry["NewName"];
                            string changed = entry["Changed"];

                            if (string.IsNullOrEmpty(userName)) userName = "[BLANK]";
                            if (string.IsNullOrEmpty(newName)) newName = "[BLANK]";
                            if (string.IsNullOrEmpty(changed)) changed = "[BLANK]";

                            if (!string.IsNullOrEmpty(cPassword))
                            {
                                try { cPassword = DecryptGPP(cPassword); }
                                catch { cPassword = "[ENCRYPTED]"; }
                            }
                            else
                                cPassword = "[BLANK]";

                            // Unique id key per entry: file + username (fallback to index)
                            string idKey = userName != "[BLANK]"
                                ? $"{file}|{userName}"
                                : $"{file}|#{index}";

                            results.Add(new Dictionary<string, string>
                            {
                                ["File"] = file,
                                ["IdKey"] = idKey,
                                ["UserName"] = userName,
                                ["NewName"] = newName,
                                ["cPassword"] = cPassword,
                                ["Changed"] = changed
                            });
                            index++;
                        }
                    }
                    catch (Exception ex)
                    {
                        Logger.Status($"Error parsing GPP XML {file}: {ex.Message}", "warn");
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Error searching for GPP files: {ex.Message}", "warn");
            }
            return results;
        }

        private List<Dictionary<string, string>> ParseGPPXml(string file, XmlDocument xmlDoc)
        {
            var entries = new List<Dictionary<string, string>>();

            string parentXPath;
            string userAttr;

            if (file.Contains("Groups.xml"))
            {
                parentXPath = "/Groups/User";
                userAttr = "userName";
            }
            else if (file.Contains("Services.xml"))
            {
                parentXPath = "/NTServices/NTService";
                userAttr = "accountName";
            }
            else if (file.Contains("Scheduledtasks.xml"))
            {
                parentXPath = "/ScheduledTasks/Task";
                userAttr = "runAs";
            }
            else if (file.Contains("DataSources.xml"))
            {
                parentXPath = "/DataSources/DataSource";
                userAttr = "username";
            }
            else if (file.Contains("Printers.xml"))
            {
                parentXPath = "/Printers/SharedPrinter";
                userAttr = "username";
            }
            else
            {
                parentXPath = "/Drives/Drive";
                userAttr = "username";
            }

            XmlNodeList parents = xmlDoc.SelectNodes(parentXPath);

            if (parents != null && parents.Count > 0)
            {
                foreach (XmlNode parent in parents)
                {
                    string cPassword = "";
                    string userName = "";
                    string newName = "";
                    string changed = "";

                    // Properties is a child of each parent entry
                    XmlNode props = parent.SelectSingleNode("Properties");
                    if (props?.Attributes != null)
                    {
                        foreach (XmlAttribute attr in props.Attributes)
                        {
                            if (attr.Name.Equals("cpassword", StringComparison.OrdinalIgnoreCase))
                                cPassword = attr.Value;
                            if (attr.Name.Equals(userAttr, StringComparison.OrdinalIgnoreCase))
                                userName = attr.Value;
                            if (attr.Name.Equals("newName", StringComparison.OrdinalIgnoreCase))
                                newName = attr.Value;
                        }
                    }

                    if (parent.Attributes != null)
                    {
                        foreach (XmlAttribute attr in parent.Attributes)
                        {
                            if (attr.Name.Equals("changed", StringComparison.OrdinalIgnoreCase))
                                changed = attr.Value;
                        }
                    }

                    // Only emit entries that actually carry a cpassword attribute.
                    if (string.IsNullOrEmpty(cPassword))
                        continue;

                    entries.Add(new Dictionary<string, string>
                    {
                        ["cPassword"] = cPassword,
                        ["UserName"] = userName,
                        ["NewName"] = newName,
                        ["Changed"] = changed
                    });
                }
            }

            // Fallback: XPath matched nothing (e.g. namespace issues). Regex over raw XML,
            // capturing every cpassword occurrence so multiple entries are still surfaced.
            if (entries.Count == 0)
            {
                var xml = xmlDoc.InnerXml;
                var cpMatches = System.Text.RegularExpressions.Regex.Matches(xml, @"cpassword=""([^""]*)""", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
                var unMatches = System.Text.RegularExpressions.Regex.Matches(xml, @"(?:userName|accountName|runAs|username)=""([^""]*)""", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
                var chMatches = System.Text.RegularExpressions.Regex.Matches(xml, @"changed=""([^""]*)""", System.Text.RegularExpressions.RegexOptions.IgnoreCase);

                for (int i = 0; i < cpMatches.Count; i++)
                {
                    entries.Add(new Dictionary<string, string>
                    {
                        ["cPassword"] = cpMatches[i].Groups[1].Value,
                        ["UserName"] = i < unMatches.Count ? unMatches[i].Groups[1].Value : "",
                        ["NewName"] = "",
                        ["Changed"] = i < chMatches.Count ? chMatches[i].Groups[1].Value : ""
                    });
                }
            }

            return entries;
        }

        private static string DecryptGPP(string cPassword)
        {
            int mod = cPassword.Length % 4;
            switch (mod)
            {
                case 1:
                    cPassword = cPassword.Substring(0, cPassword.Length - 1);
                    break;
                case 2:
                case 3:
                    cPassword += new string('=', 4 - mod);
                    break;
            }

            byte[] base64decoded = Convert.FromBase64String(cPassword);

            using (var aes = new AesCryptoServiceProvider())
            {
                byte[] aesKey =
                {
                    0x4e, 0x99, 0x06, 0xe8, 0xfc, 0xb6, 0x6c, 0xc9,
                    0xfa, 0xf4, 0x93, 0x10, 0x62, 0x0f, 0xfe, 0xe8,
                    0xf4, 0x96, 0xe8, 0x06, 0xcc, 0x05, 0x79, 0x90,
                    0x20, 0x9b, 0x09, 0xa4, 0x33, 0xb6, 0x6c, 0x1b
                };
                aes.IV = new byte[aes.IV.Length];
                aes.Key = aesKey;

                using (ICryptoTransform decryptor = aes.CreateDecryptor())
                {
                    byte[] outBlock = decryptor.TransformFinalBlock(base64decoded, 0, base64decoded.Length);
                    return System.Text.Encoding.Unicode.GetString(outBlock);
                }
            }
        }
    }
}
