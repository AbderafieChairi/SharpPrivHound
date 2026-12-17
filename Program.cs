using System;
using System.Collections.Generic;
using SharpPrivHound.Engine;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound
{
    class Program
    {
        static void Main(string[] args)
        {
            Options options = Options.Parse(args);
            if (!string.IsNullOrEmpty(options.Error))
            {
                Logger.Error(options.Error);
                PrintHelp();
                return;
            }
            if (options.ShowHelp)
            {
                PrintHelp();
                return;
            }

            string hostname = Environment.MachineName.ToUpper();
            string outputPath = options.OutputPath ??
                $"privhound_{hostname}_{DateTime.Now:yyyyMMdd_HHmmss}.json";
            bool standaloneIconUpload = options.StandaloneIconUpload;
            bool standaloneQueryUpload = options.StandaloneQueryUpload;
            string bhUrl = options.BloodHoundUrl;
            string bhToken = options.BloodHoundToken;

            Logger.WriteBanner("1.4.0 (C# Port)", hostname, Environment.UserDomainName, Environment.UserName);

            if (options.ExportCustomNodes)
            {
                ExportHelpers.ExportCustomNodesJson(outputPath);
                Logger.Success($"Exported custom nodes to {outputPath}");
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
            var collectors = new List<ICollector>
            {
                new SharpPrivHound.Collectors.ServiceCollector(),
                new SharpPrivHound.Collectors.ProcessCollector(),
                new SharpPrivHound.Collectors.RegistryCollector(),
                new SharpPrivHound.Collectors.TokenPrivilegeCollector(),
                new SharpPrivHound.Collectors.TaskCollector(),
                new SharpPrivHound.Collectors.CredentialCollector(),
                new SharpPrivHound.Collectors.FileSystemCollector(),
                new SharpPrivHound.Collectors.JITAndMiscCollector(),
                new SharpPrivHound.Collectors.AdvancedTechCollector(),
                new SharpPrivHound.Collectors.CachedCredsCollector(),
                new SharpPrivHound.Collectors.COMHijackingCollector(),
                new SharpPrivHound.Collectors.LoginPathCollector(),
                new SharpPrivHound.Collectors.CrossUserPrivilegeCollector(),
                new SharpPrivHound.Collectors.SecurityAuditCollector(),
                new SharpPrivHound.Collectors.UserActivityCollector(),
                new SharpPrivHound.Collectors.AppCredentialCollector(),
                new SharpPrivHound.Collectors.NetworkAuditCollector(),
                new SharpPrivHound.Collectors.InterestingFiles.GPPCollector(),
                new SharpPrivHound.Collectors.InterestingFiles.InterestingFilesCollector(),
                new SharpPrivHound.Collectors.InterestingFiles.UnattendedCollector(),
                new SharpPrivHound.Collectors.NamedPipes.NamedPipesCollector(),
                new SharpPrivHound.Collectors.FileAnalysisCollector(),
                new SharpPrivHound.Collectors.WindowsCredentialCollector(),
                new SharpPrivHound.Collectors.DpapiBrowserCollector(),
                new SharpPrivHound.Collectors.NetworkActiveDirectoryCollector(),
                new SharpPrivHound.Collectors.SystemDefenseCollector(),
                new SharpPrivHound.Collectors.EventCloudFileCollector(),
                new SharpPrivHound.Collectors.AppCmdSecurityCollector(),
                new SharpPrivHound.Collectors.DeepAdCollector(),
                new SharpPrivHound.Collectors.PatchCveCollector(),
                new SharpPrivHound.Collectors.EventsUserCollector()
            };

            foreach (ICollector collector in collectors)
                engine.RegisterCollector(collector);

            if (options.ListModules)
            {
                Logger.Status("Available modules:", "info");
                foreach (ICollector collector in collectors)
                    Console.WriteLine($"  {collector.Name}");
                return;
            }

            if (options.SelectedModules.Count > 0)
            {
                var unknown = new List<string>();
                foreach (string selected in options.SelectedModules)
                {
                    if (!collectors.Exists(c => c.Name.Equals(selected,
                        StringComparison.OrdinalIgnoreCase)))
                        unknown.Add(selected);
                }
                if (unknown.Count > 0)
                {
                    Logger.Error("Unknown module(s): " + string.Join(", ", unknown));
                    return;
                }
            }

            if (options.NoCredTest)
            {
                options.SkipChecks.Add("LoginPaths");
                options.SkipChecks.Add("CrossUserPrivileges");
            }

            engine.Run(options.SkipChecks,
                options.SelectedModules.Count == 0 ? null : options.SelectedModules,
                options.Format == OutputFormat.Console);

            if (options.Format == OutputFormat.Json)
                engine.Export(outputPath);
            else
                Logger.Summary("\n  === CONSOLE COLLECTION COMPLETE ===",
                    ConsoleColor.Green);

            // Automatically export custom nodes JSON for JSON runs.
            string customNodesPath = null;
            if (options.Format == OutputFormat.Json)
            {
                customNodesPath = "privhound_customnodes.json";
                ExportHelpers.ExportCustomNodesJson(customNodesPath);
                Logger.Info($"Exported custom nodes to {customNodesPath}");
            }

            // Handle BloodHound API injection if URL and Token are provided
            if (!string.IsNullOrEmpty(bhUrl) && !string.IsNullOrEmpty(bhToken))
            {
                var bhClient = new BloodHoundClient(bhUrl, bhToken);
                bhClient.SyncCustomNodes(ExportHelpers.GetPrivHoundCustomNodes()).GetAwaiter().GetResult();
                bhClient.SyncSavedQueries(ExportHelpers.GetPrivHoundSavedQueries()).GetAwaiter().GetResult();
            }

            if (options.ZipOutput)
            {
                ExportHelpers.ZipOutputFile(outputPath);
                if (!string.IsNullOrEmpty(customNodesPath))
                    ExportHelpers.ZipOutputFile(customNodesPath);
            }
        }

        private static void PrintHelp()
        {
            Console.WriteLine("SharpPrivHound.exe [-L] [-M module1,module2]");
            Console.WriteLine("                   [-f console|json] [-o filename.json]");
            Console.WriteLine();
            Console.WriteLine("  -L, --list       List available modules");
            Console.WriteLine("  -M, --modules    Execute only selected comma-separated modules");
            Console.WriteLine("  -f, --format     Output format: console or json (default: json)");
            Console.WriteLine("  -o, --output     JSON output filename (requires -f json)");
            Console.WriteLine("  -NoCredTest      Skip credential validation and cross-user credential checks");
            Console.WriteLine("  -SkipChecks      Skip comma-separated modules");
        }
    }
}
