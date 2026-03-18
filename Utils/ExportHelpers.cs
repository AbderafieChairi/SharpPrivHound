using Newtonsoft.Json;
using System.IO;

namespace SharpPrivHound.Utils
{
    public static class ExportHelpers
    {
        public static void ExportOpenGraphJson(GraphBuilder graph, string path)
        {
            var payload = new
            {
                metadata = new { source_kind = "" },
                graph = new
                {
                    nodes = graph.Nodes,
                    edges = graph.Edges
                }
            };

            string json = JsonConvert.SerializeObject(payload, Formatting.Indented);
            File.WriteAllText(path, json);
        }

        public static void ExportCustomNodesJson(string path)
        {
            var customNodes = new System.Collections.Generic.Dictionary<string, object>
            {
                { "PHUser", new { icon = new { name = "fa-user-secret", color = "#58a6ff", type = "font-awesome" } } },
                { "PHPrivTarget", new { icon = new { name = "fa-crown", color = "#f85149", type = "font-awesome" } } },
                { "PHEndpoint", new { icon = new { name = "fa-desktop", color = "#8b949e", type = "font-awesome" } } },
                { "PHService", new { icon = new { name = "fa-gear", color = "#d29922", type = "font-awesome" } } },
                { "PHUnquotedPath", new { icon = new { name = "fa-route", color = "#f0883e", type = "font-awesome" } } },
                { "PHWritablePath", new { icon = new { name = "fa-folder-open", color = "#da3633", type = "font-awesome" } } },
                { "PHRegistryMisconfig", new { icon = new { name = "fa-key", color = "#f85149", type = "font-awesome" } } },
                { "PHTokenPrivilege", new { icon = new { name = "fa-shield-halved", color = "#a371f7", type = "font-awesome" } } },
                { "PHScheduledTask", new { icon = new { name = "fa-clock", color = "#7ee787", type = "font-awesome" } } },
                { "PHAutoRun", new { icon = new { name = "fa-play", color = "#f0883e", type = "font-awesome" } } },
                { "PHWritableRegKey", new { icon = new { name = "fa-pen-to-square", color = "#da3633", type = "font-awesome" } } },
                { "PHStoredCredential", new { icon = new { name = "fa-unlock", color = "#f85149", type = "font-awesome" } } },
                { "PHGPPPassword", new { icon = new { name = "fa-key", color = "#f85149", type = "font-awesome" } } },
                { "PHUnattendFile", new { icon = new { name = "fa-file-lines", color = "#f0883e", type = "font-awesome" } } },
                { "PHPSHistory", new { icon = new { name = "fa-terminal", color = "#58a6ff", type = "font-awesome" } } },
                { "PHSensitiveFile", new { icon = new { name = "fa-file-shield", color = "#f0883e", type = "font-awesome" } } },
                { "PHUACBypass", new { icon = new { name = "fa-shield", color = "#f85149", type = "font-awesome" } } },
                { "PHWritableProgramDir", new { icon = new { name = "fa-folder", color = "#da3633", type = "font-awesome" } } },
                { "PHLocalUser", new { icon = new { name = "fa-user", color = "#d29922", type = "font-awesome" } } },
                { "PHUserProfile", new { icon = new { name = "fa-address-card", color = "#58a6ff", type = "font-awesome" } } },
                { "PHJITAdminTool", new { icon = new { name = "fa-user-clock", color = "#f0883e", type = "font-awesome" } } },
                { "PHPrintSpooler", new { icon = new { name = "fa-print", color = "#f85149", type = "font-awesome" } } },
                { "PHWSUSConfig", new { icon = new { name = "fa-download", color = "#f85149", type = "font-awesome" } } },
                { "PHSCCMCredential", new { icon = new { name = "fa-server", color = "#f85149", type = "font-awesome" } } },
                { "PHCOMHijack", new { icon = new { name = "fa-puzzle-piece", color = "#a371f7", type = "font-awesome" } } },
                { "PHNamedPipe", new { icon = new { name = "fa-faucet", color = "#f0883e", type = "font-awesome" } } },
                { "PHCachedCreds", new { icon = new { name = "fa-database", color = "#d29922", type = "font-awesome" } } },
                { "PHWMISubscription", new { icon = new { name = "fa-bolt", color = "#a371f7", type = "font-awesome" } } },
                { "PHWebClientRelay", new { icon = new { name = "fa-share-nodes", color = "#f85149", type = "font-awesome" } } },
                { "PHShadowCopy", new { icon = new { name = "fa-hard-drive", color = "#8b949e", type = "font-awesome" } } }
            };

            string json = JsonConvert.SerializeObject(customNodes, Formatting.Indented);
            File.WriteAllText(path, json);
        }
    }
}
