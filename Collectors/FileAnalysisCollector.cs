using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Text.RegularExpressions;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;
using YamlDotNet.Serialization;

namespace SharpPrivHound.Collectors
{
    public class FileAnalysisCollector : ICollector
    {
        public string Name => "FileAnalysis";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        private const int MaxRoots = 16;
        private const int MaxDepth = 8;
        private const int MaxDirectories = 10000;
        private const int MaxFiles = 20000;
        private const int MaxCatalogMatches = 5000;
        private const int MaxRegexMatches = 2000;
        private const long MaxTextFileSize = 10 * 1024 * 1024;

        private sealed class SensitiveConfig
        {
            [YamlMember(Alias = "search")]
            public List<SensitiveSearch> Search { get; set; }
        }

        private sealed class SensitiveSearch
        {
            [YamlMember(Alias = "name")]
            public string Name { get; set; }

            [YamlMember(Alias = "value")]
            public SensitiveSearchValue Value { get; set; }
        }

        private sealed class SensitiveSearchValue
        {
            [YamlMember(Alias = "disable")]
            public List<string> Disable { get; set; }

            [YamlMember(Alias = "files")]
            public List<SensitiveFileEntry> Files { get; set; }
        }

        private sealed class SensitiveFileEntry
        {
            [YamlMember(Alias = "name")]
            public string Name { get; set; }

            [YamlMember(Alias = "value")]
            public SensitiveFileValue Value { get; set; }
        }

        private sealed class SensitiveFileValue
        {
            [YamlMember(Alias = "disable")]
            public List<string> Disable { get; set; }

            [YamlMember(Alias = "type")]
            public string Type { get; set; }

            [YamlMember(Alias = "check_extra_path")]
            public string CheckExtraPath { get; set; }

            [YamlMember(Alias = "files")]
            public List<SensitiveFileEntry> Files { get; set; }

            [YamlMember(Alias = "bad_regex")]
            public string BadRegex { get; set; }

            [YamlMember(Alias = "very_bad_regex")]
            public string VeryBadRegex { get; set; }

            [YamlMember(Alias = "good_regex")]
            public string GoodRegex { get; set; }

            [YamlMember(Alias = "line_grep")]
            public string LineGrep { get; set; }

            [YamlMember(Alias = "only_bad_lines")]
            public bool? OnlyBadLines { get; set; }

            [YamlMember(Alias = "remove_empty_lines")]
            public bool? RemoveEmptyLines { get; set; }

            [YamlMember(Alias = "remove_regex")]
            public string RemoveRegex { get; set; }

            [YamlMember(Alias = "remove_path")]
            public string RemovePath { get; set; }

            [YamlMember(Alias = "just_list_file")]
            public bool? JustListFile { get; set; }
        }

        private sealed class RegexConfig
        {
            [YamlMember(Alias = "regular_expresions")]
            public List<RegexCategory> Categories { get; set; }
        }

        private sealed class RegexCategory
        {
            [YamlMember(Alias = "name")]
            public string Name { get; set; }

            [YamlMember(Alias = "regexes")]
            public List<RegexEntry> Regexes { get; set; }
        }

        private sealed class RegexEntry
        {
            [YamlMember(Alias = "name")]
            public string Name { get; set; }

            [YamlMember(Alias = "regex")]
            public string Pattern { get; set; }

            [YamlMember(Alias = "caseinsensitive")]
            public bool CaseInsensitive { get; set; }

            [YamlMember(Alias = "falsePositives")]
            public bool FalsePositives { get; set; }

            [YamlMember(Alias = "extra_grep")]
            public string ExtraGrep { get; set; }
        }

        private sealed class CatalogPattern
        {
            public string Category;
            public string Pattern;
            public string CheckExtraPath;
            public string Type;
            public string BadRegex;
            public string VeryBadRegex;
            public string GoodRegex;
            public string LineGrep;
            public bool OnlyBadLines;
            public bool RemoveEmptyLines;
            public string RemoveRegex;
            public string RemovePath;
            public bool JustListFile;
        }

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Running bounded PEASS file analysis...", "info");

            var roots = GetRoots();
            var catalogPatterns = LoadCatalogPatterns();
            var regexCategories = LoadRegexCategories();

            var catalogMatches = FindCatalogMatches(graph, roots, catalogPatterns);
            var textFiles = EnumerateTextFiles(roots);
            var regexMatchCount = ScanRegexes(graph, textFiles, regexCategories);

            Logger.Status(
                $"File analysis found {catalogMatches} catalog match(es) and {regexMatchCount} regex match(es)",
                catalogMatches + regexMatchCount > 0 ? "finding" : "info");
        }

        private static string ReadEmbeddedResource(string fileName)
        {
            Assembly assembly = Assembly.GetExecutingAssembly();
            foreach (string name in assembly.GetManifestResourceNames())
            {
                if (name.EndsWith("." + fileName, StringComparison.OrdinalIgnoreCase))
                {
                    using (var stream = assembly.GetManifestResourceStream(name))
                    using (var reader = new StreamReader(stream))
                    {
                        return reader.ReadToEnd();
                    }
                }
            }
            return null;
        }

        private static IDeserializer CreateDeserializer()
        {
            return new DeserializerBuilder()
                .IgnoreUnmatchedProperties()
                .Build();
        }

        private List<CatalogPattern> LoadCatalogPatterns()
        {
            var patterns = new List<CatalogPattern>();
            string yaml = ReadEmbeddedResource("sensitive_files.yaml");
            if (string.IsNullOrEmpty(yaml)) return patterns;

            try
            {
                SensitiveConfig config = CreateDeserializer().Deserialize<SensitiveConfig>(yaml);
                if (config?.Search == null) return patterns;

                foreach (SensitiveSearch search in config.Search)
                {
                    if (search?.Value == null) continue;
                    if (search.Value.Disable != null &&
                        search.Value.Disable.Exists(v => v.Equals("winpeas", StringComparison.OrdinalIgnoreCase)))
                        continue;

                    FlattenCatalogFiles(search.Name, search.Value.Files, patterns);
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Could not load sensitive_files.yaml: {ex.Message}", "warn");
            }

            return patterns;
        }

        private static void FlattenCatalogFiles(string category, IEnumerable<SensitiveFileEntry> entries,
            ICollection<CatalogPattern> patterns)
        {
            if (entries == null) return;

            foreach (SensitiveFileEntry entry in entries)
            {
                if (string.IsNullOrWhiteSpace(entry?.Name)) continue;
                SensitiveFileValue value = entry.Value;
                if (value?.Disable != null &&
                    value.Disable.Exists(v => v.Equals("winpeas", StringComparison.OrdinalIgnoreCase)))
                    continue;
                if (value == null)
                {
                    patterns.Add(new CatalogPattern
                    {
                        Category = category,
                        Pattern = entry.Name,
                        Type = "f"
                    });
                    continue;
                }

                if (!string.IsNullOrEmpty(value.CheckExtraPath) ||
                    value.Files == null ||
                    value.Files.Count == 0 ||
                    string.Equals(value.Type, "d", StringComparison.OrdinalIgnoreCase))
                {
                    patterns.Add(new CatalogPattern
                    {
                        Category = category,
                        Pattern = entry.Name,
                        CheckExtraPath = value.CheckExtraPath,
                        Type = value.Type ?? "f",
                        BadRegex = value.BadRegex,
                        VeryBadRegex = value.VeryBadRegex,
                        GoodRegex = value.GoodRegex,
                        LineGrep = value.LineGrep,
                        OnlyBadLines = value.OnlyBadLines == true,
                        RemoveEmptyLines = value.RemoveEmptyLines == true,
                        RemoveRegex = value.RemoveRegex,
                        RemovePath = value.RemovePath,
                        JustListFile = value.JustListFile == true
                    });
                }

                FlattenCatalogFiles(category, value.Files, patterns);
            }
        }

        private List<RegexEntry> LoadRegexCategories()
        {
            var entries = new List<RegexEntry>();
            string yaml = ReadEmbeddedResource("regexes.yaml");
            if (string.IsNullOrEmpty(yaml)) return entries;

            try
            {
                RegexConfig config = CreateDeserializer().Deserialize<RegexConfig>(yaml);
                if (config?.Categories == null) return entries;

                foreach (RegexCategory category in config.Categories)
                {
                    if (category?.Regexes == null) continue;
                    foreach (RegexEntry entry in category.Regexes)
                    {
                        if (entry == null || entry.FalsePositives ||
                            string.IsNullOrWhiteSpace(entry.Pattern))
                            continue;

                        entry.Name = (category.Name ?? "Uncategorized") + "/" + (entry.Name ?? "Unknown");
                        entries.Add(entry);
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Could not load regexes.yaml: {ex.Message}", "warn");
            }

            return entries;
        }

        private static List<string> GetRoots()
        {
            var roots = new List<string>();
            void Add(string path)
            {
                if (!string.IsNullOrEmpty(path) && Directory.Exists(path) &&
                    !roots.Exists(v => v.Equals(path, StringComparison.OrdinalIgnoreCase)))
                    roots.Add(path);
            }

            Add(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
            Add(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData));
            Add(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
            Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
            Add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
            Add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
            Add(Environment.GetEnvironmentVariable("SystemRoot"));
            Add(Environment.GetEnvironmentVariable("SystemDrive"));

            string usersRoot = Path.Combine(
                Environment.GetEnvironmentVariable("SystemDrive") ?? "C:",
                "Users");
            if (Directory.Exists(usersRoot))
            {
                try
                {
                    foreach (string userProfile in Directory.GetDirectories(usersRoot))
                        Add(userProfile);
                }
                catch { }
            }

            if (roots.Count > MaxRoots) roots.RemoveRange(MaxRoots, roots.Count - MaxRoots);
            return roots;
        }

        private int FindCatalogMatches(GraphBuilder graph, IEnumerable<string> roots,
            IEnumerable<CatalogPattern> patterns)
        {
            int matchCount = 0;
            var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string currentUserId = graph.NewId("user", Environment.UserName);

            foreach (string root in roots)
            {
                var candidates = new List<Tuple<string, bool>>();
                foreach (string file in EnumerateFiles(root))
                    candidates.Add(Tuple.Create(file, false));
                foreach (string directory in EnumerateDirectories(root))
                    candidates.Add(Tuple.Create(directory, true));

                foreach (Tuple<string, bool> candidate in candidates)
                {
                    string file = candidate.Item1;
                    if (file.IndexOf("$Recycle.Bin", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        file.IndexOf("Recycle Bin", StringComparison.OrdinalIgnoreCase) >= 0)
                        continue;
                    bool isDirectory = candidate.Item2;
                    foreach (CatalogPattern catalog in patterns)
                    {
                        if (matchCount >= MaxCatalogMatches) break;
                        if (isDirectory != string.Equals(catalog.Type, "d",
                            StringComparison.OrdinalIgnoreCase))
                            continue;

                        bool matched = false;
                        if (!string.IsNullOrEmpty(catalog.CheckExtraPath))
                        {
                            try
                            {
                                string normalized = file.Replace('\\', '/');
                                matched = Regex.IsMatch(normalized, catalog.CheckExtraPath,
                                    RegexOptions.IgnoreCase);
                            }
                            catch { }
                        }
                        else
                        {
                            matched = WildcardMatch(Path.GetFileName(file), catalog.Pattern);
                        }

                        if (!matched || !seenPaths.Add(file)) continue;
                        if (!string.IsNullOrEmpty(catalog.RemovePath) &&
                            MatchesSeparatedRegex(file, catalog.RemovePath))
                            continue;

                        var lineMatches = AnalyzeCatalogFile(file, catalog);
                        if (!catalog.JustListFile && !lineMatches.HasMatch &&
                            (catalog.BadRegex != null || catalog.VeryBadRegex != null ||
                             catalog.LineGrep != null))
                            continue;

                        string fileId = graph.NewId("sensfile", file);
                        graph.AddNode(fileId, new[] { "PHSensitiveFile" }, new Dictionary<string, object>
                        {
                            { "name", $"FILE:{Path.GetFileName(file)}@{graph.Hostname}" },
                            { "file_path", file },
                            { "catalog_category", catalog.Category },
                            { "catalog_type", isDirectory ? "directory" : "file" },
                            { "line_match_count", lineMatches.MatchCount },
                            { "hostname", graph.Hostname }
                        });
                        graph.AddEdge(currentUserId, fileId, "PHCanReadSensitiveFile",
                            new Dictionary<string, object>
                            {
                                { "source", "PEASS sensitive_files.yaml" },
                                { "catalog_category", catalog.Category }
                            });
                        graph.AddFinding("FileAnalysisCatalog", "MEDIUM",
                            $"PEASS sensitive-file catalog matched '{catalog.Category}' at {file}",
                            "Review the file for credentials, keys, configuration, or deployment secrets.");
                        Logger.Status($"Sensitive file match: {catalog.Category} -> {file}", "finding");
                        matchCount++;
                    }
                    if (matchCount >= MaxCatalogMatches) break;
                }
                if (matchCount >= MaxCatalogMatches) break;
            }

            return matchCount;
        }

        private sealed class CatalogLineMatches
        {
            public bool HasMatch;
            public int MatchCount;
        }

        private static CatalogLineMatches AnalyzeCatalogFile(string path, CatalogPattern catalog)
        {
            var result = new CatalogLineMatches();
            if (catalog.JustListFile || catalog.Type == "d" ||
                !File.Exists(path))
                return result;

            try
            {
                var info = new FileInfo(path);
                if (!info.Exists || info.Length <= 0 || info.Length > MaxTextFileSize)
                    return result;

                foreach (string rawLine in File.ReadLines(path))
                {
                    string line = rawLine;
                    if (catalog.RemoveEmptyLines && string.IsNullOrWhiteSpace(line))
                        continue;
                    if (!string.IsNullOrEmpty(catalog.RemoveRegex) &&
                        MatchesSeparatedRegex(line, catalog.RemoveRegex))
                        continue;
                    if (!string.IsNullOrEmpty(catalog.RemovePath) &&
                        MatchesSeparatedRegex(path, catalog.RemovePath))
                        continue;

                    bool linePass = true;
                    if (!string.IsNullOrEmpty(catalog.LineGrep))
                        linePass = MatchesSeparatedRegex(line, catalog.LineGrep);
                    if (!linePass) continue;

                    bool hasBad = false;
                    if (!string.IsNullOrEmpty(catalog.BadRegex))
                        hasBad = MatchesSeparatedRegex(line, catalog.BadRegex);
                    if (!string.IsNullOrEmpty(catalog.VeryBadRegex) &&
                        MatchesSeparatedRegex(line, catalog.VeryBadRegex))
                        hasBad = true;

                    if (catalog.OnlyBadLines)
                    {
                        if (!hasBad) continue;
                    }

                    bool goodMatch = !string.IsNullOrEmpty(catalog.GoodRegex) &&
                        MatchesSeparatedRegex(line, catalog.GoodRegex);

                    if (hasBad || catalog.BadRegex == null &&
                        catalog.VeryBadRegex == null &&
                        catalog.LineGrep == null ||
                        goodMatch)
                    {
                        result.MatchCount++;
                        result.HasMatch = true;
                        if (result.MatchCount >= 50) break;
                    }
                }
            }
            catch { }
            return result;
        }

        private static bool MatchesSeparatedRegex(string text, string pattern)
        {
            if (string.IsNullOrEmpty(pattern) || text == null) return false;
            foreach (string part in pattern.Split('|'))
            {
                string trimmed = part.Trim();
                if (trimmed.Length == 0) continue;
                trimmed = trimmed.Trim('\'', '"');
                try
                {
                    if (Regex.IsMatch(text, trimmed, RegexOptions.IgnoreCase))
                        return true;
                }
                catch { }
            }
            return false;
        }

        private static IEnumerable<string> EnumerateDirectories(string root)
        {
            var directories = new List<string>();
            var pending = new Stack<Tuple<string, int>>();
            pending.Push(Tuple.Create(root, 0));
            int visited = 0;

            while (pending.Count > 0 && directories.Count < MaxDirectories)
            {
                Tuple<string, int> item = pending.Pop();
                if (item.Item2 > MaxDepth) continue;

                visited++;
                if (visited > MaxDirectories) break;
                try
                {
                    foreach (string directory in Directory.GetDirectories(item.Item1))
                    {
                        directories.Add(directory);
                        if (item.Item2 < MaxDepth)
                            pending.Push(Tuple.Create(directory, item.Item2 + 1));
                        if (directories.Count >= MaxDirectories) break;
                    }
                }
                catch { }
            }
            return directories;
        }

        private static IEnumerable<string> EnumerateFiles(string root)
        {
            var files = new List<string>();
            var pending = new Stack<Tuple<string, int>>();
            pending.Push(Tuple.Create(root, 0));
            int dirs = 0;

            while (pending.Count > 0 && files.Count < MaxFiles)
            {
                Tuple<string, int> item = pending.Pop();
                if (item.Item2 > MaxDepth) continue;

                dirs++;
                if (dirs > MaxDirectories) break;

                try
                {
                    foreach (string file in Directory.GetFiles(item.Item1))
                    {
                        files.Add(file);
                        if (files.Count >= MaxFiles) break;
                    }
                    if (item.Item2 < MaxDepth)
                    {
                        foreach (string dir in Directory.GetDirectories(item.Item1))
                        {
                            pending.Push(Tuple.Create(dir, item.Item2 + 1));
                        }
                    }
                }
                catch { }
            }

            return files;
        }

        private static List<string> EnumerateTextFiles(IEnumerable<string> roots)
        {
            var result = new List<string>();
            var allowedExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                ".txt", ".text", ".md", ".markdown", ".toml", ".rtf",
                ".cnf", ".conf", ".config", ".json", ".yml", ".yaml", ".xml", ".xaml",
                ".py", ".js", ".html", ".c", ".cpp", ".pl", ".rb", ".smali", ".java", ".php",
                ".bat", ".ps1", ".ini", ".properties", ".env", ".cfg", ".csv"
            };

            foreach (string root in roots)
            {
                foreach (string file in EnumerateFiles(root))
                {
                    if (result.Count >= MaxFiles) break;
                    string extension = Path.GetExtension(file);
                    if (!allowedExtensions.Contains(extension)) continue;

                    try
                    {
                        var info = new FileInfo(file);
                        if (!info.Exists || info.Length <= 0 || info.Length > MaxTextFileSize) continue;
                        result.Add(file);
                    }
                    catch { }
                }
                if (result.Count >= MaxFiles) break;
            }

            return result;
        }

        private int ScanRegexes(GraphBuilder graph, IEnumerable<string> textFiles,
            IEnumerable<RegexEntry> regexEntries)
        {
            int matchCount = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);
            var compiled = new List<Tuple<RegexEntry, Regex>>();

            foreach (RegexEntry entry in regexEntries)
            {
                try
                {
                    var options = entry.CaseInsensitive ? RegexOptions.IgnoreCase : RegexOptions.None;
                    compiled.Add(Tuple.Create(entry, new Regex(entry.Pattern, options)));
                }
                catch { }
            }

            foreach (string file in textFiles)
            {
                string[] lines;
                try
                {
                    lines = File.ReadAllLines(file);
                }
                catch
                {
                    continue;
                }

                foreach (Tuple<RegexEntry, Regex> item in compiled)
                {
                    if (matchCount >= MaxRegexMatches) break;

                    bool found = false;
                    foreach (string line in lines)
                    {
                        if (item.Item2.IsMatch(line))
                        {
                            if (!string.IsNullOrEmpty(item.Item1.ExtraGrep))
                            {
                                string extra = item.Item1.ExtraGrep
                                    .Replace("-Ev ", "")
                                    .Replace("-ev ", "")
                                    .Trim();
                                if (!string.IsNullOrEmpty(extra))
                                {
                                    try
                                    {
                                        if (Regex.IsMatch(line, extra,
                                            RegexOptions.IgnoreCase))
                                            continue;
                                    }
                                    catch { }
                                }
                            }
                            found = true;
                            break;
                        }
                    }
                    if (!found) continue;

                    string fileId = graph.NewId("sensfile", file);
                    graph.AddNode(fileId, new[] { "PHSensitiveFile" }, new Dictionary<string, object>
                    {
                        { "name", $"FILE:{Path.GetFileName(file)}@{graph.Hostname}" },
                        { "file_path", file },
                        { "hostname", graph.Hostname }
                    });
                    graph.AddEdge(currentUserId, fileId, "PHContainsSecret",
                        new Dictionary<string, object>
                        {
                            { "source", "PEASS regexes.yaml" },
                            { "secret_category", item.Item1.Name }
                        });
                    graph.AddFinding("FileAnalysisRegex", "HIGH",
                        $"PEASS regex matched secret category '{item.Item1.Name}' in {file}",
                        "Review and rotate the discovered secret if it is valid.");
                    Logger.Status($"Secret pattern match: {item.Item1.Name} -> {file}", "finding");
                    matchCount++;
                }
                if (matchCount >= MaxRegexMatches) break;
            }

            return matchCount;
        }

        private static bool WildcardMatch(string text, string pattern)
        {
            if (string.IsNullOrEmpty(pattern)) return false;

            try
            {
                string escaped = Regex.Escape(pattern)
                    .Replace("\\*", ".*")
                    .Replace("\\?", ".");
                return Regex.IsMatch(text, "^" + escaped + "$", RegexOptions.IgnoreCase);
            }
            catch
            {
                return false;
            }
        }
    }
}
