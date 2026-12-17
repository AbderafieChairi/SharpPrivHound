using System;
using System.Collections.Generic;
using SharpPrivHound.Engine;
using SharpPrivHound.Utils;

namespace SharpPrivHound
{
    class Program
    {
        static void Main(string[] args)
        {
            string hostname = Environment.MachineName.ToUpper();
            string outputFormat = "All";
            string outputPath = $"privhound_{hostname}_{DateTime.Now:yyyyMMdd_HHmmss}.json";
            List<string> skipChecks = new List<string>();
            bool noCredTest = false;
            string bhUrl = null;
            string bhToken = null;
            bool standaloneIconUpload = false;
            bool standaloneQueryUpload = false;

            for (int i = 0; i < args.Length; i++)
            {
                if (args[i].Equals("-OutputPath", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                    outputPath = args[++i];
                else if (args[i].Equals("-OutputFormat", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                    outputFormat = args[++i];
                else if (args[i].Equals("-SkipChecks", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                    skipChecks.AddRange(args[++i].Split(','));
                else if (args[i].Equals("-NoCredTest", StringComparison.OrdinalIgnoreCase))
                    noCredTest = true;
                else if (args[i].Equals("-BURL", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                    bhUrl = args[++i];
                else if (args[i].Equals("-Token", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                    bhToken = args[++i];
                else if (args[i].Equals("upload-icons", StringComparison.OrdinalIgnoreCase))
                    standaloneIconUpload = true;
                else if (args[i].Equals("upload-queries", StringComparison.OrdinalIgnoreCase))
                    standaloneQueryUpload = true;
            }

            Logger.WriteBanner("1.4.0 (C# Port)", hostname, Environment.UserDomainName, Environment.UserName);

            if (outputFormat.Equals("BloodHound-customnodes", StringComparison.OrdinalIgnoreCase))
            {
                ExportHelpers.ExportCustomNodesJson(outputPath);
                return;
            }

            if (standaloneIconUpload)
            {
                if (!string.IsNullOrEmpty(bhUrl) && !string.IsNullOrEmpty(bhToken))
                {
                    var bhClient = new BloodHoundClient(bhUrl, bhToken);
                    bhClient.SyncCustomNodes(ExportHelpers.GetPrivHoundCustomNodes()).GetAwaiter().GetResult();
                }
                else
                {
                    Logger.Error("Standalone icon upload requires -BURL and -Token parameters.");
                }
                return;
            }

            if (standaloneQueryUpload)
            {
                if (!string.IsNullOrEmpty(bhUrl) && !string.IsNullOrEmpty(bhToken))
                {
                    var bhClient = new BloodHoundClient(bhUrl, bhToken);
                    bhClient.SyncSavedQueries(ExportHelpers.GetPrivHoundSavedQueries()).GetAwaiter().GetResult();
                }
                else
                {
                    Logger.Error("Standalone query upload requires -BURL and -Token parameters.");
                }
                return;
            }

            var engine = new PrivHoundEngine(hostname);

            engine.RegisterCollector(new SharpPrivHound.Collectors.ServiceCollector());
            engine.RegisterCollector(new SharpPrivHound.Collectors.ProcessCollector());
            engine.RegisterCollector(new SharpPrivHound.Collectors.RegistryCollector());
            engine.RegisterCollector(new SharpPrivHound.Collectors.TokenPrivilegeCollector());
            engine.RegisterCollector(new SharpPrivHound.Collectors.TaskCollector());
            engine.RegisterCollector(new SharpPrivHound.Collectors.CredentialCollector());
            engine.RegisterCollector(new SharpPrivHound.Collectors.FileSystemCollector());
            engine.RegisterCollector(new SharpPrivHound.Collectors.JITAndMiscCollector());
            engine.RegisterCollector(new SharpPrivHound.Collectors.AdvancedTechCollector());
            engine.RegisterCollector(new SharpPrivHound.Collectors.CachedCredsCollector());
            engine.RegisterCollector(new SharpPrivHound.Collectors.COMHijackingCollector());
            engine.RegisterCollector(new SharpPrivHound.Collectors.LoginPathCollector());
            engine.RegisterCollector(new SharpPrivHound.Collectors.CrossUserPrivilegeCollector());
            engine.RegisterCollector(new SharpPrivHound.Collectors.SecurityAuditCollector());
            engine.RegisterCollector(new SharpPrivHound.Collectors.UserActivityCollector());
            engine.RegisterCollector(new SharpPrivHound.Collectors.AppCredentialCollector());
            engine.RegisterCollector(new SharpPrivHound.Collectors.NetworkAuditCollector());
            engine.RegisterCollector(new SharpPrivHound.Collectors.InterestingFiles.GPPCollector());
            engine.RegisterCollector(new SharpPrivHound.Collectors.InterestingFiles.InterestingFilesCollector());
            engine.RegisterCollector(new SharpPrivHound.Collectors.InterestingFiles.UnattendedCollector());
            engine.RegisterCollector(new SharpPrivHound.Collectors.NamedPipes.NamedPipesCollector());

            engine.Run(skipChecks);
            engine.Export(outputPath);

            // Automatically export custom nodes JSON to match original script behavior
            string customNodesPath = "privhound_customnodes.json";
            ExportHelpers.ExportCustomNodesJson(customNodesPath);
            Logger.Info($"Exported custom nodes to {customNodesPath}");

            // Handle BloodHound API injection if URL and Token are provided
            if (!string.IsNullOrEmpty(bhUrl) && !string.IsNullOrEmpty(bhToken))
            {
                var bhClient = new BloodHoundClient(bhUrl, bhToken);
                bhClient.SyncCustomNodes(ExportHelpers.GetPrivHoundCustomNodes()).GetAwaiter().GetResult();
                bhClient.SyncSavedQueries(ExportHelpers.GetPrivHoundSavedQueries()).GetAwaiter().GetResult();
            }

            // Handle ZIP output format
            if (outputFormat.Equals("Zip", StringComparison.OrdinalIgnoreCase))
            {
                ExportHelpers.ZipOutputFile(outputPath);
                ExportHelpers.ZipOutputFile(customNodesPath);
            }
        }
    }
}
