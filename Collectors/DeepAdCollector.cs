using System;
using System.Collections.Generic;
using System.DirectoryServices;
using System.DirectoryServices.ActiveDirectory;
using System.Security.AccessControl;
using System.Security.Principal;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    public class DeepAdCollector : ICollector
    {
        public string Name => "DeepAD";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        private const int TrustedForDelegation = 0x00080000;
        private const int PartOfDomain = 0x00020000;

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Checking deep Active Directory delegation and ACL candidates...", "info");
            int count = 0;
            count += CheckDomainObjects(graph);
            Logger.Status($"Found {count} deep AD candidate(s)",
                count > 0 ? "finding" : "info");
        }

        private int CheckDomainObjects(GraphBuilder graph)
        {
            int count = 0;
            try
            {
                using (DirectoryEntry rootDse = new DirectoryEntry("LDAP://RootDSE"))
                {
                    object context = rootDse.Properties["defaultNamingContext"].Value;
                    if (context == null) return 0;
                    string namingContext = context.ToString();
                    string domain = namingContext.Replace("DC=", "")
                        .Replace(",","").Replace(" ",".");

                    using (DirectoryEntry root = new DirectoryEntry("LDAP://" + namingContext))
                    using (DirectorySearcher searcher = new DirectorySearcher(root,
                        "(|(objectCategory=person)(objectCategory=computer)(objectCategory=msDS-GroupManagedServiceAccount))",
                        new[]
                        {
                            "cn", "distinguishedName", "sAMAccountName",
                            "servicePrincipalName", "userAccountControl",
                            "msDS-AllowedToActOnBehalfOfOtherIdentity",
                            "msDS-GroupMSAMembership", "scriptPath",
                            "adminCount", "nTSecurityDescriptor"
                        },
                        SearchScope.Subtree))
                    {
                        searcher.PageSize = 500;
                        searcher.SizeLimit = 500;
                        searcher.PropertiesToLoad.Add("objectSid");

                        foreach (SearchResult result in searcher.FindAll())
                        {
                            string name = GetProperty(result, "cn");
                            if (string.IsNullOrEmpty(name)) continue;
                            string dn = GetProperty(result, "distinguishedName");
                            string sam = GetProperty(result, "sAMAccountName");
                            string sid = GetSid(result);

                            int uac = GetIntProperty(result, "userAccountControl");
                            if ((uac & TrustedForDelegation) != 0)
                            {
                                count += AddAdCandidate(graph, "UnconstrainedDelegation",
                                    "PHADUnconstrainedDelegation",
                                    name, dn, domain,
                                    "MEDIUM",
                                    "Account has TRUSTED_FOR_DELEGATION enabled.");
                            }

                            string[] spns = GetMultiProperty(result, "servicePrincipalName");
                            if (spns.Length > 0)
                            {
                                count += AddAdCandidate(graph, "SpnAccount",
                                    "PHADSpnAccount",
                                    name, dn, domain,
                                    "LOW",
                                    "Account has " + spns.Length + " service principal name(s).");
                            }

                            if (result.Properties.Contains(
                                "msDS-AllowedToActOnBehalfOfOtherIdentity"))
                            {
                                count += AddAdCandidate(graph, "RbcdCandidate",
                                    "PHADRbcdCandidate",
                                    name, dn, domain,
                                    "HIGH",
                                    "msDS-AllowedToActOnBehalfOfOtherIdentity is populated.");
                            }

                            if (result.Properties.Contains("msDS-GroupMSAMembership"))
                            {
                                count += AddAdCandidate(graph, "GmsaReaderCandidate",
                                    "PHADGmsaReaderCandidate",
                                    name, dn, domain,
                                    "MEDIUM",
                                    "Account object contains a gMSA reader/ACL indicator.");
                            }

                            string scriptPath = GetProperty(result, "scriptPath");
                            if (!string.IsNullOrEmpty(scriptPath))
                            {
                                count += AddAdCandidate(graph, "LogonScript",
                                    "PHADLogonScript",
                                    name, dn, domain,
                                    "LOW",
                                    "Logon script reference: " + scriptPath);
                            }

                            int adminCount = GetIntProperty(result, "adminCount");
                            if (adminCount == 1)
                            {
                                count += AddAdCandidate(graph, "AdminCount",
                                    "PHADAdminCount",
                                    name, dn, domain,
                                    "LOW",
                                    "AdminCount is 1; review protected-group ACL and group membership.");
                            }

                            count += CheckWriteRights(graph, result, name, dn, domain, sid);
                            if (count >= 500) break;
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Deep AD inventory unavailable or denied: {ex.Message}", "warn");
            }
            return count;
        }

        private int CheckWriteRights(GraphBuilder graph, SearchResult result,
            string name, string dn, string domain, string sid)
        {
            if (!result.Properties.Contains("nTSecurityDescriptor")) return 0;
            try
            {
                var descriptors = result.Properties["nTSecurityDescriptor"];
                if (descriptors == null || descriptors.Count == 0) return 0;

                byte[] bytes = descriptors[0] as byte[];
                if (bytes == null) return 0;
                var sd = new RawSecurityDescriptor(bytes, 0);
                if (sd.DiscretionaryAcl == null) return 0;

                using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                {
                    string currentSid = identity.User?.Value;
                    if (string.IsNullOrEmpty(currentSid)) return 0;

                    foreach (CommonAce ace in sd.DiscretionaryAcl)
                    {
                        if (ace.AceQualifier != AceQualifier.AccessAllowed ||
                            ace.SecurityIdentifier.Value != currentSid)
                            continue;

                        ActiveDirectoryRights rights = (ActiveDirectoryRights)ace.AccessMask;
                        if ((rights & ActiveDirectoryRights.GenericAll) != 0 ||
                            (rights & ActiveDirectoryRights.GenericWrite) != 0 ||
                            (rights & ActiveDirectoryRights.WriteDacl) != 0 ||
                            (rights & ActiveDirectoryRights.WriteOwner) != 0)
                        {
                            return AddAdCandidate(graph, "AclWriteCandidate",
                                "PHADAclWriteCandidate",
                                name, dn, domain,
                                "HIGH",
                                "Current SID has a potentially privileged AD object right: " +
                                rights);
                        }
                    }
                }
            }
            catch { }
            return 0;
        }

        private int AddAdCandidate(GraphBuilder graph, string category,
            string kind, string name, string dn, string domain,
            string severity, string description)
        {
            string nodeId = graph.NewId("adcandidate",
                $"{category}|{dn}|{name}");
            graph.AddNode(nodeId, new[] { kind, "PHADCandidate" },
                new Dictionary<string, object>
                {
                    { "name", $"AD:{category}:{name}@{domain}" },
                    { "category", category },
                    { "object_name", name },
                    { "distinguished_name", dn },
                    { "domain", domain },
                    { "hostname", graph.Hostname }
                });

            string currentUserId = graph.NewId("user", Environment.UserName);
            graph.AddEdge(currentUserId, nodeId, "PHCanObserveADCandidate",
                new Dictionary<string, object>
                {
                    { "category", category },
                    { "confidence", "candidate" }
                });
            graph.AddFinding(category, severity,
                $"{category}: {name}. {description}",
                "Verify object ACLs and execution prerequisites before treating this as exploitable.");
            return 1;
        }

        private static string GetProperty(SearchResult result, string name)
        {
            return result.Properties.Contains(name) &&
                   result.Properties[name].Count > 0
                ? result.Properties[name][0]?.ToString()
                : null;
        }

        private static int GetIntProperty(SearchResult result, string name)
        {
            string value = GetProperty(result, name);
            int parsed;
            return int.TryParse(value, out parsed) ? parsed : 0;
        }

        private static string[] GetMultiProperty(SearchResult result, string name)
        {
            if (!result.Properties.Contains(name)) return new string[0];
            var values = new List<string>();
            foreach (object value in result.Properties[name])
            {
                if (value != null) values.Add(value.ToString());
            }
            return values.ToArray();
        }

        private static string GetSid(SearchResult result)
        {
            if (!result.Properties.Contains("objectSid")) return null;
            var values = result.Properties["objectSid"];
            if (values == null || values.Count == 0) return null;
            byte[] sidBytes = values[0] as byte[];
            return sidBytes == null ? null : new SecurityIdentifier(sidBytes, 0).Value;
        }
    }
}
