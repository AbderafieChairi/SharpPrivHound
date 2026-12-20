using System;
using System.Collections.Generic;
using System.IO;

namespace SharpPrivHound
{
    public enum OutputFormat
    {
        Console,
        Json
    }

    public sealed class Options
    {
        public bool ListModules { get; private set; }
        public HashSet<string> SelectedModules { get; } =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public OutputFormat Format { get; private set; } = OutputFormat.Json;
        public string OutputPath { get; private set; }
        public bool NoCredTest { get; private set; }
        public HashSet<string> SkipChecks { get; } =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public string BloodHoundUrl { get; private set; }
        public string BloodHoundToken { get; private set; }
        public bool StandaloneIconUpload { get; private set; }
        public bool StandaloneQueryUpload { get; private set; }
        public bool ExportCustomNodes { get; private set; }
        public bool ZipOutput { get; private set; }
        public bool IncludeSecrets { get; private set; }
        public Dictionary<string, string> ExtraOptions { get; } =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public bool ShowHelp { get; private set; }
        public string Error { get; private set; }

        public static Options Parse(string[] args)
        {
            var options = new Options();
            if (args == null) return options;

            for (int i = 0; i < args.Length; i++)
            {
                string arg = args[i];
                if (arg.Equals("-L", StringComparison.OrdinalIgnoreCase) ||
                    arg.Equals("--list", StringComparison.OrdinalIgnoreCase))
                {
                    options.ListModules = true;
                }
                else if (arg.Equals("-M", StringComparison.OrdinalIgnoreCase) ||
                         arg.Equals("--modules", StringComparison.OrdinalIgnoreCase))
                {
                    if (!options.ReadValue(args, ref i, out string value))
                    {
                        options.Error = "-M requires a comma-separated module list.";
                        break;
                    }
                    foreach (string module in value.Split(','))
                    {
                        string trimmed = module.Trim();
                        if (!string.IsNullOrEmpty(trimmed))
                            options.SelectedModules.Add(trimmed);
                    }
                }
                else if (arg.Equals("-f", StringComparison.OrdinalIgnoreCase) ||
                         arg.Equals("--format", StringComparison.OrdinalIgnoreCase))
                {
                    if (!options.ReadValue(args, ref i, out string value))
                    {
                        options.Error = "-f requires console or json.";
                        break;
                    }
                    if (value.Equals("console", StringComparison.OrdinalIgnoreCase))
                        options.Format = OutputFormat.Console;
                    else if (value.Equals("json", StringComparison.OrdinalIgnoreCase))
                        options.Format = OutputFormat.Json;
                    else
                    {
                        options.Error = "Invalid format. Use console or json.";
                        break;
                    }
                }
                else if (arg.Equals("-o", StringComparison.OrdinalIgnoreCase) ||
                         arg.Equals("--output", StringComparison.OrdinalIgnoreCase))
                {
                    if (!options.ReadValue(args, ref i, out string value))
                    {
                        options.Error = "-o requires an output filename.";
                        break;
                    }
                    options.OutputPath = value;
                }
                else if (arg.Equals("-NoCredTest", StringComparison.OrdinalIgnoreCase))
                {
                    options.NoCredTest = true;
                }
                else if (arg.Equals("-IncludeSecrets", StringComparison.OrdinalIgnoreCase))
                {
                    options.IncludeSecrets = true;
                }
                else if (arg.Equals("-SkipChecks", StringComparison.OrdinalIgnoreCase) ||
                         arg.Equals("--skip", StringComparison.OrdinalIgnoreCase))
                {
                    if (!options.ReadValue(args, ref i, out string value))
                    {
                        options.Error = "-SkipChecks requires a comma-separated module list.";
                        break;
                    }
                    foreach (string module in value.Split(','))
                    {
                        string trimmed = module.Trim();
                        if (!string.IsNullOrEmpty(trimmed))
                            options.SkipChecks.Add(trimmed);
                    }
                }
                else if (arg.Equals("-OutputPath", StringComparison.OrdinalIgnoreCase) ||
                         arg.Equals("--output-path", StringComparison.OrdinalIgnoreCase))
                {
                    if (options.ReadValue(args, ref i, out string value))
                        options.OutputPath = value;
                }
                else if (arg.Equals("-OutputFormat", StringComparison.OrdinalIgnoreCase))
                {
                    if (options.ReadValue(args, ref i, out string value))
                    {
                        if (value.Equals("Zip", StringComparison.OrdinalIgnoreCase))
                            options.ZipOutput = true;
                        else if (value.Equals("BloodHound-customnodes",
                            StringComparison.OrdinalIgnoreCase))
                            options.ExportCustomNodes = true;
                    }
                }
                else if (arg.Equals("-BURL", StringComparison.OrdinalIgnoreCase))
                {
                    if (options.ReadValue(args, ref i, out string value))
                        options.BloodHoundUrl = value;
                }
                else if (arg.Equals("-Token", StringComparison.OrdinalIgnoreCase))
                {
                    if (options.ReadValue(args, ref i, out string value))
                        options.BloodHoundToken = value;
                }
                else if (arg.Equals("-e", StringComparison.OrdinalIgnoreCase))
                {
                    if (!options.ReadValue(args, ref i, out string value))
                    {
                        options.Error = "-e requires KEY=VALUE.";
                        break;
                    }
                    int eqIndex = value.IndexOf('=');
                    if (eqIndex <= 0)
                    {
                        options.Error = "-e requires KEY=VALUE.";
                        break;
                    }
                    string key = value.Substring(0, eqIndex).Trim();
                    string val = value.Substring(eqIndex + 1).Trim().Trim('"');
                    if (string.IsNullOrWhiteSpace(val))
                    {
                        options.Error = $"-e {key}= requires a value.";
                        break;
                    }
                    options.ExtraOptions[key] = val;
                }
                else if (arg.Equals("upload-icons", StringComparison.OrdinalIgnoreCase))
                    options.StandaloneIconUpload = true;
                else if (arg.Equals("upload-queries", StringComparison.OrdinalIgnoreCase))
                    options.StandaloneQueryUpload = true;
                else if (arg.Equals("-h", StringComparison.OrdinalIgnoreCase) ||
                         arg.Equals("--help", StringComparison.OrdinalIgnoreCase))
                    options.ShowHelp = true;
            }

            if (!string.IsNullOrEmpty(options.OutputPath) &&
                options.Format == OutputFormat.Console)
                options.Error = "-o is only valid with -f json.";

            if (!string.IsNullOrEmpty(options.OutputPath) &&
                options.OutputPath != "zip")
                options.OutputPath = EnsureJsonExtension(options.OutputPath);

            return options;
        }

        private bool ReadValue(string[] args, ref int index, out string value)
        {
            value = null;
            if (index + 1 >= args.Length) return false;
            value = args[++index];
            return !string.IsNullOrWhiteSpace(value);
        }

        private static string EnsureJsonExtension(string path)
        {
            if (Path.GetExtension(path).Equals(".json",
                StringComparison.OrdinalIgnoreCase))
                return path;
            return Path.ChangeExtension(path, ".json");
        }
    }
}
