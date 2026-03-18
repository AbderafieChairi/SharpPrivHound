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
            }

            Logger.WriteBanner("1.4.0 (C# Port)", hostname, Environment.UserDomainName, Environment.UserName);

            if (outputFormat.Equals("BloodHound-customnodes", StringComparison.OrdinalIgnoreCase))
            {
                ExportHelpers.ExportCustomNodesJson(outputPath);
                return;
            }

            var engine = new PrivHoundEngine(hostname);

            engine.RegisterCollector(new SharpPrivHound.Collectors.ServiceCollector());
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

            engine.Run(skipChecks);
            engine.Export(outputPath);
        }
    }
}
