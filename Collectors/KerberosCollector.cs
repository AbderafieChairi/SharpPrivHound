using System;
using System.Collections.Generic;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;
using SharpPrivHound.Utils.Kerberos;

namespace SharpPrivHound.Collectors
{
    public class KerberosCollector : ICollector
    {
        public string Name => "Kerberos";

        private readonly List<KerberosTicket> _tickets = new List<KerberosTicket>();
        private readonly bool _includeAllUsers;
        private readonly bool _metadataExportRequested;

        public KerberosCollector(IReadOnlyDictionary<string, string> extraOptions = null)
        {
            if (extraOptions == null) return;
            if (extraOptions.TryGetValue("ALL_USERS", out string allUsers))
            {
                _includeAllUsers = allUsers.Equals("TRUE", StringComparison.OrdinalIgnoreCase) ||
                                   allUsers == "1";
            }
            if (extraOptions.TryGetValue("EXPORT_TICKET_METADATA", out string exportMetadata))
            {
                _metadataExportRequested = exportMetadata.Equals("TRUE",
                    StringComparison.OrdinalIgnoreCase) || exportMetadata == "1";
            }
        }

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Enumerating available Kerberos tickets...", "info");
            _tickets.Clear();
            try
            {
                _tickets.AddRange(KerberosTicketCache.ListAvailableTickets(_includeAllUsers));
            }
            catch (UnauthorizedAccessException ex)
            {
                graph.AddDiagnostic(Name, "EnumerateTicketCache", "ACCESS_DENIED",
                    "WARN", ex.Message);
                Logger.Status(ex.Message, "warn");
                return;
            }
            catch (Exception ex)
            {
                graph.AddDiagnostic(Name, "EnumerateTicketCache",
                    Logger.ClassifyException(ex), "WARN", ex.Message);
                Logger.Status($"Kerberos ticket enumeration unavailable: {ex.Message}", "warn");
                return;
            }

            string currentUserId = graph.NewId("user", Environment.UserName);
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (KerberosTicket ticket in _tickets)
            {
                string user = string.IsNullOrEmpty(ticket.User)
                    ? Environment.UserDomainName + "\\" + Environment.UserName
                    : ticket.User;
                string key = user + "|" + ticket.ServerName + "|" +
                             ticket.RealmName + "|" + Format(ticket.EndTime);
                if (!seen.Add(key))
                    continue;

                string serviceClass = GetServiceClass(ticket.ServerName);
                bool privilegedTarget = IsPrivilegedTarget(serviceClass);
                bool delegationRelevant = HasDelegationFlag(ticket.TicketFlags);

                string ticketId = graph.NewId("kerberos-ticket",
                    key);
                graph.AddNode(ticketId, new[] { "PHKerberosTicket" },
                    new Dictionary<string, object>
                    {
                        { "name", $"KERBEROS:{ticket.ServerName}@{ticket.RealmName}".ToUpperInvariant() },
                        { "user", user },
                        { "server_name", ticket.ServerName },
                        { "realm", ticket.RealmName },
                        { "start_time", Format(ticket.StartTime) },
                        { "end_time", Format(ticket.EndTime) },
                        { "renew_time", Format(ticket.RenewTime) },
                        { "encryption_type", ticket.EncryptionType },
                        { "ticket_flags", ticket.TicketFlags },
                        { "service_class", serviceClass },
                        { "privileged_target", privilegedTarget },
                        { "delegation_relevant", delegationRelevant },
                        { "ticket_material_export", _metadataExportRequested ? "metadata-only" : "disabled" },
                        { "hostname", graph.Hostname }
                    });
                graph.AddEdge(currentUserId, ticketId, "PHHasKerberosTicket",
                    new Dictionary<string, object>
                    {
                        { "mitre", "T1558" },
                        { "source", "LSA ticket cache" }
                    });

                bool delegateTicket = delegationRelevant;
                graph.AddFinding("KerberosTickets",
                    privilegedTarget && delegateTicket ? "MEDIUM"
                        : privilegedTarget ? "MEDIUM" : "LOW",
                    $"Kerberos ticket for {ticket.ServerName} ({ticket.RealmName}), " +
                    $"expires {Format(ticket.EndTime)}",
                    $"Service class: {serviceClass}. " +
                    "Review scope and delegation settings only under authorized testing.");
            }

            Logger.Status($"Found {_tickets.Count} Kerberos ticket(s)",
                _tickets.Count > 0 ? "finding" : "info");
        }

        public void PrintConsole(GraphBuilder graph)
        {
            Logger.ConsoleSection(Name);
            if (_tickets.Count == 0)
            {
                Logger.ConsoleResult("No available Kerberos tickets.", false);
                return;
            }

            foreach (KerberosTicket ticket in _tickets)
            {
                Console.WriteLine(
                    "  User: {0}\n" +
                    "    Server: {1}\n" +
                    "    Realm: {2}\n" +
                    "    Start: {3}\n" +
                    "    End: {4}\n" +
                    "    Renew: {5}\n" +
                    "    Encryption: {6}\n" +
                    "    Flags: {7}",
                    ticket.User ?? (Environment.UserDomainName + "\\" + Environment.UserName),
                    ticket.ServerName ?? "",
                    ticket.RealmName ?? "",
                    Format(ticket.StartTime),
                    Format(ticket.EndTime),
                    Format(ticket.RenewTime),
                    ticket.EncryptionType ?? "",
                    ticket.TicketFlags ?? "");
            }
        }

        private static string Format(DateTime? value)
        {
            return value.HasValue ? value.Value.ToString("yyyy-MM-dd HH:mm:ss") : "";
        }

        private static bool HasDelegationFlag(string ticketFlags)
        {
            return !string.IsNullOrEmpty(ticketFlags) &&
                   (ticketFlags.IndexOf("Forwardable", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    ticketFlags.IndexOf("Forwarded", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    ticketFlags.IndexOf("Proxiable", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    ticketFlags.IndexOf("OkAsDelegate", StringComparison.OrdinalIgnoreCase) >= 0);
        }

        private static string GetServiceClass(string serverName)
        {
            if (string.IsNullOrEmpty(serverName))
                return "Unknown";

            string lower = serverName.Trim().ToLowerInvariant();
            if (lower.StartsWith("krbtgt/", StringComparison.Ordinal))
                return "TicketGrantingTicket";
            if (lower.StartsWith("cifs/", StringComparison.Ordinal) ||
                lower.StartsWith("host/", StringComparison.Ordinal) ||
                lower.StartsWith("restrictedkrbhost/", StringComparison.Ordinal))
                return "HostOrFileAccess";
            if (lower.StartsWith("ldap/", StringComparison.Ordinal))
                return "DirectoryAccess";
            if (lower.StartsWith("http/", StringComparison.Ordinal) ||
                lower.StartsWith("wsman/", StringComparison.Ordinal) ||
                lower.StartsWith("wmi/", StringComparison.Ordinal))
                return "RemoteAdministration";
            if (lower.StartsWith("mssqlsvc/", StringComparison.Ordinal) ||
                lower.StartsWith("termsrv/", StringComparison.Ordinal))
                return "DatabaseOrRemoteDesktop";
            if (lower.StartsWith("rpcss/", StringComparison.Ordinal))
                return "DCOM";
            return "Other";
        }

        private static bool IsPrivilegedTarget(string serviceClass)
        {
            return serviceClass == "TicketGrantingTicket" ||
                   serviceClass == "DirectoryAccess" ||
                   serviceClass == "RemoteAdministration" ||
                   serviceClass == "DatabaseOrRemoteDesktop";
        }
    }
}
