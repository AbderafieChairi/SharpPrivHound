using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net.NetworkInformation;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    public class NetworkAuditCollector : ICollector
    {
        public string Name => "NetworkAudit";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Performing Network Situational Awareness audit...");

            ListListeningPorts(graph);
            GetArpTable(graph);
            GetDnsCache(graph);
        }

        private void ListListeningPorts(GraphBuilder graph)
        {
            try
            {
                IPGlobalProperties properties = IPGlobalProperties.GetIPGlobalProperties();
                TcpConnectionInformation[] connections = properties.GetActiveTcpConnections();
                System.Net.IPEndPoint[] listeners = properties.GetActiveTcpListeners();

                foreach (var listener in listeners)
                {
                    graph.AddNode(graph.NewId("network", $"Port_{listener.Port}"), new[] { "PHNamedPipe" }, new Dictionary<string, object>
                    {
                        { "name", $"Listening Port: {listener.Port}" },
                        { "address", listener.Address.ToString() },
                        { "port", listener.Port },
                        { "protocol", "TCP" }
                    });
                }
            }
            catch (Exception ex) { Logger.Status($"Error listing ports: {ex.Message}", "error"); }
        }

        private void GetArpTable(GraphBuilder graph)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo("arp", "-a")
                {
                    RedirectStandardOutput = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };

                using (Process process = Process.Start(psi))
                {
                    string output = process.StandardOutput.ReadToEnd();
                    string[] lines = output.Split(new[] { Environment.NewLine }, StringSplitOptions.RemoveEmptyEntries);

                    foreach (string line in lines)
                    {
                        if (line.Contains("dynamic") || line.Contains("static"))
                        {
                            graph.AddNode(graph.NewId("network", $"ARP_{line.Trim()}"), new[] { "PHEndpoint" }, new Dictionary<string, object>
                            {
                                { "name", $"ARP Entry: {line.Trim()}" },
                                { "raw_line", line.Trim() }
                            });
                        }
                    }
                }
            }
            catch { }
        }

        private void GetDnsCache(GraphBuilder graph)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo("ipconfig", "/displaydns")
                {
                    RedirectStandardOutput = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };

                using (Process process = Process.Start(psi))
                {
                    string output = process.StandardOutput.ReadToEnd();
                    if (output.Length > 1000) output = output.Substring(0, 1000) + "... [TRUNCATED]";

                    graph.AddNode(graph.NewId("network", "DNSCache"), new[] { "PHSensitiveFile" }, new Dictionary<string, object>
                    {
                        { "name", "DNS Cache Snapshot" },
                        { "preview", output }
                    });
                }
            }
            catch { }
        }
    }
}
