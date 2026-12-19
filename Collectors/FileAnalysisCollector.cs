using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    public class FileAnalysisCollector : ICollector
    {
        public string Name => "FileAnalysis";
        public void PrintConsole(GraphBuilder graph)
        {
            Logger.ConsoleSection(Name);

            var findings = graph.GetCollectorFindings();
            if (findings.Count == 0)
            {
                Logger.ConsoleResult("No findings.", false);
                return;
            }

            int shown = 0;
            for (int i = 0; i < findings.Count && shown < 250; i++)
            {
                var finding = findings[i];
                Console.ForegroundColor =
                    finding.Severity.Equals("CRITICAL", StringComparison.OrdinalIgnoreCase)
                        ? ConsoleColor.Red
                        : finding.Severity.Equals("HIGH", StringComparison.OrdinalIgnoreCase)
                            ? ConsoleColor.Yellow
                            : finding.Severity.Equals("MEDIUM", StringComparison.OrdinalIgnoreCase)
                                ? ConsoleColor.Cyan
                                : ConsoleColor.Gray;
                Console.WriteLine($"  [{finding.Severity}] {finding.Check}: {finding.Description}");
                Console.ResetColor();

                if (i < _consoleMatchDetails.Count &&
                    string.Equals(_consoleMatchDetails[i].Check, finding.Check, StringComparison.Ordinal))
                {
                    PrintConsoleMatchDetail(_consoleMatchDetails[i]);
                }

                shown++;
            }
        }

        private const int MaxRoots = 16;
        private const int MaxDepth = 8;
        private const int MaxDirectories = 10000;
        private const int MaxFiles = 20000;
        private const int MaxDirectoriesPerRoot = 2000;
        private const int MaxFilesPerRoot = 3500;
        private const int MaxCatalogMatches = 5000;
        private const int MaxRegexMatches = 2000;
        private const long MaxCatalogFileSize = 10 * 1024 * 1024;
        private const long MaxRegexFileSize = 2 * 1024 * 1024;
        private const int MaxLineLength = 4096;
        private const int MaxConsoleLineSamples = 5;
        private const int MaxConsoleValueLength = 200;
        private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(100);
        private readonly List<ConsoleMatchDetail> _consoleMatchDetails = new List<ConsoleMatchDetail>();
        private readonly string _rootDir;

        public FileAnalysisCollector(IReadOnlyDictionary<string, string> extraOptions = null)
        {
            if (extraOptions != null &&
                extraOptions.TryGetValue("ROOT_DIR", out string rootDir) &&
                !string.IsNullOrWhiteSpace(rootDir))
            {
                _rootDir = rootDir.Trim();
            }
        }

        private sealed class SensitiveConfig
        {
            public List<SensitiveSearch> Search { get; set; }
        }

        private sealed class SensitiveSearch
        {
            public string Name { get; set; }
            public SensitiveSearchValue Value { get; set; }
        }

        private sealed class SensitiveSearchValue
        {
            public List<string> Disable { get; set; }
            public List<SensitiveFileEntry> Files { get; set; }
        }

        private sealed class SensitiveFileEntry
        {
            public string Name { get; set; }
            public SensitiveFileValue Value { get; set; }
        }

        private sealed class SensitiveFileValue
        {
            public List<string> Disable { get; set; }
            public string Type { get; set; }
            public string CheckExtraPath { get; set; }
            public List<SensitiveFileEntry> Files { get; set; }
            public string BadRegex { get; set; }
            public string VeryBadRegex { get; set; }
            public string GoodRegex { get; set; }
            public string LineGrep { get; set; }
            public bool? OnlyBadLines { get; set; }
            public bool? RemoveEmptyLines { get; set; }
            public string RemoveRegex { get; set; }
            public string RemovePath { get; set; }
            public bool? JustListFile { get; set; }
        }

        private sealed class RegexConfig
        {
            public List<RegexCategory> Categories { get; set; }
        }

        private sealed class RegexCategory
        {
            public string Name { get; set; }
            public List<RegexEntry> Regexes { get; set; }
        }

        private sealed class RegexEntry
        {
            public string Name { get; set; }
            public string Pattern { get; set; }
            public bool CaseInsensitive { get; set; }
            public bool FalsePositives { get; set; }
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
            public Regex[] CompiledBadRegex;
            public Regex[] CompiledVeryBadRegex;
            public Regex[] CompiledGoodRegex;
            public Regex[] CompiledLineGrep;
            public Regex[] CompiledRemoveRegex;
            public Regex[] CompiledRemovePath;
        }

        private sealed class ScanSnapshot
        {
            public readonly List<string> Files = new List<string>();
            public readonly List<string> Directories = new List<string>();
            public readonly List<string> TextFiles = new List<string>();
        }

        private sealed class CompiledRegexRule
        {
            public RegexEntry Entry;
            public Regex PatternRegex;
            public Regex ExtraGrepRegex;
            public string RequiredLiteral;
            public StringComparison LiteralComparison;
        }

        private readonly struct ScannableLine
        {
            public readonly int LineNumber;
            public readonly string Text;

            public ScannableLine(int lineNumber, string text)
            {
                LineNumber = lineNumber;
                Text = text;
            }
        }

        private sealed class LineMatchSample
        {
            public int LineNumber;
            public string Pattern;
            public string MatchedValue;
            public int MatchIndex;
            public string LineText;
        }

        private sealed class ConsoleMatchDetail
        {
            public string Check;
            public string Pattern;
            public string PathRegex;
            public List<LineMatchSample> LineSamples;
        }

        private sealed class RegexMatchResult
        {
            public string File;
            public string SecretCategory;
            public string Pattern;
            public int LineNumber;
            public string MatchedValue;
            public int MatchIndex;
            public string LineText;
        }

        public void Execute(GraphBuilder graph)
        {
            _consoleMatchDetails.Clear();
            Logger.Status("Running bounded PEASS file analysis...", "info");

            var roots = GetRoots();
            var catalogPatterns = LoadCatalogPatterns();
            var regexCategories = LoadRegexCategories();
            var snapshot = CollectScanSnapshot(roots);

            var catalogMatches = FindCatalogMatches(graph, snapshot, catalogPatterns);
            var regexMatchCount = ScanRegexes(graph, snapshot.TextFiles, regexCategories);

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

        private List<CatalogPattern> LoadCatalogPatterns()
        {
            var patterns = new List<CatalogPattern>();
            string yaml = ReadEmbeddedResource("sensitive_files.yaml");
            if (string.IsNullOrEmpty(yaml)) return patterns;

            try
            {
                object parsed = SimpleYamlParser.Parse(yaml);
                Dictionary<string, object> root = SimpleYamlParser.AsMap(parsed);
                List<object> searches = SimpleYamlParser.AsList(
                    SimpleYamlParser.GetValue(root, "search"));
                if (searches == null) return patterns;

                foreach (object item in searches)
                {
                    Dictionary<string, object> search = SimpleYamlParser.AsMap(item);
                    if (search == null) continue;
                    string name = SimpleYamlParser.AsString(
                        SimpleYamlParser.GetValue(search, "name"));
                    Dictionary<string, object> value = SimpleYamlParser.AsMap(
                        SimpleYamlParser.GetValue(search, "value"));
                    if (value == null) continue;
                    List<string> disable = GetStringList(value, "disable");
                    if (disable.Exists(v => v.Equals("winpeas", StringComparison.OrdinalIgnoreCase)))
                        continue;

                    List<SensitiveFileEntry> entries = ParseSensitiveEntries(
                        SimpleYamlParser.GetValue(value, "files"));
                    FlattenCatalogFiles(name, entries, patterns);
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Could not load sensitive_files.yaml: {ex.Message}", "warn");
            }

            return patterns;
        }

        private static List<string> GetStringList(IDictionary<string, object> map,
            string key)
        {
            var result = new List<string>();
            object value = SimpleYamlParser.GetValue(map, key);
            List<object> items = SimpleYamlParser.AsList(value);
            if (items != null)
            {
                foreach (object item in items)
                {
                    string text = SimpleYamlParser.AsString(item);
                    if (!string.IsNullOrEmpty(text)) result.Add(text);
                }
            }
            else
            {
                string text = SimpleYamlParser.AsString(value);
                if (!string.IsNullOrEmpty(text)) result.Add(text);
            }
            return result;
        }

        private static List<SensitiveFileEntry> ParseSensitiveEntries(object value)
        {
            var entries = new List<SensitiveFileEntry>();
            List<object> items = SimpleYamlParser.AsList(value);
            if (items == null) return entries;

            foreach (object item in items)
            {
                Dictionary<string, object> map = SimpleYamlParser.AsMap(item);
                if (map == null) continue;
                var entry = new SensitiveFileEntry
                {
                    Name = SimpleYamlParser.AsString(
                        SimpleYamlParser.GetValue(map, "name"))
                };
                Dictionary<string, object> entryValue = SimpleYamlParser.AsMap(
                    SimpleYamlParser.GetValue(map, "value"));
                if (entryValue != null)
                {
                    var parsedValue = new SensitiveFileValue
                    {
                        Disable = GetStringList(entryValue, "disable"),
                        Type = SimpleYamlParser.AsString(
                            SimpleYamlParser.GetValue(entryValue, "type")),
                        CheckExtraPath = SimpleYamlParser.AsString(
                            SimpleYamlParser.GetValue(entryValue, "check_extra_path")),
                        BadRegex = SimpleYamlParser.AsString(
                            SimpleYamlParser.GetValue(entryValue, "bad_regex")),
                        VeryBadRegex = SimpleYamlParser.AsString(
                            SimpleYamlParser.GetValue(entryValue, "very_bad_regex")),
                        GoodRegex = SimpleYamlParser.AsString(
                            SimpleYamlParser.GetValue(entryValue, "good_regex")),
                        LineGrep = SimpleYamlParser.AsString(
                            SimpleYamlParser.GetValue(entryValue, "line_grep")),
                        RemoveRegex = SimpleYamlParser.AsString(
                            SimpleYamlParser.GetValue(entryValue, "remove_regex")),
                        RemovePath = SimpleYamlParser.AsString(
                            SimpleYamlParser.GetValue(entryValue, "remove_path")),
                        Files = ParseSensitiveEntries(
                            SimpleYamlParser.GetValue(entryValue, "files")),
                        OnlyBadLines = GetNullableBool(entryValue, "only_bad_lines"),
                        RemoveEmptyLines = GetNullableBool(entryValue, "remove_empty_lines"),
                        JustListFile = GetNullableBool(entryValue, "just_list_file")
                    };
                    entry.Value = parsedValue;
                }
                entries.Add(entry);
            }
            return entries;
        }

        private static bool? GetNullableBool(IDictionary<string, object> map,
            string key)
        {
            object value = SimpleYamlParser.GetValue(map, key);
            if (value is bool boolean) return boolean;
            return null;
        }

        private static string WildcardToSegmentRegex(string pattern)
        {
            return Regex.Escape(pattern ?? "")
                .Replace("\\*", "[^/]*")
                .Replace("\\?", "[^/]");
        }

        private static void FlattenCatalogFiles(string category, IEnumerable<SensitiveFileEntry> entries,
            ICollection<CatalogPattern> patterns, string parentDirRegex = null)
        {
            if (entries == null) return;

            foreach (SensitiveFileEntry entry in entries)
            {
                if (string.IsNullOrWhiteSpace(entry?.Name)) continue;
                SensitiveFileValue value = entry.Value;
                if (value?.Disable != null &&
                    value.Disable.Exists(v => v.Equals("winpeas", StringComparison.OrdinalIgnoreCase)))
                    continue;

                string scopedPath = !string.IsNullOrEmpty(parentDirRegex)
                    ? parentDirRegex + "/" + WildcardToSegmentRegex(entry.Name)
                    : null;

                if (value == null)
                {
                    patterns.Add(new CatalogPattern
                    {
                        Category = category,
                        Pattern = entry.Name,
                        CheckExtraPath = scopedPath != null ? scopedPath + "$" : null,
                        Type = "f"
                    });
                    continue;
                }

                bool hasChildren = value.Files != null && value.Files.Count > 0;
                if (!hasChildren || !string.IsNullOrEmpty(value.CheckExtraPath) || value.JustListFile == true)
                {
                    string extraPath = !string.IsNullOrEmpty(value.CheckExtraPath)
                        ? value.CheckExtraPath
                        : (scopedPath != null ? scopedPath + "$" : null);
                    patterns.Add(BuildCatalogPattern(
                        category,
                        entry.Name,
                        extraPath,
                        value.Type ?? "f",
                        value.BadRegex,
                        value.VeryBadRegex,
                        value.GoodRegex,
                        value.LineGrep,
                        value.OnlyBadLines == true,
                        value.RemoveEmptyLines == true,
                        value.RemoveRegex,
                        value.RemovePath,
                        value.JustListFile == true));
                }

                if (hasChildren)
                {
                    string childParentRegex = !string.IsNullOrEmpty(parentDirRegex)
                        ? scopedPath
                        : "(?:^|/)" + WildcardToSegmentRegex(entry.Name);
                    FlattenCatalogFiles(category, value.Files, patterns, childParentRegex);
                }
            }
        }

        private static CatalogPattern BuildCatalogPattern(
            string category, string pattern, string checkExtraPath, string type,
            string badRegex, string veryBadRegex, string goodRegex, string lineGrep,
            bool onlyBadLines, bool removeEmptyLines, string removeRegex,
            string removePath, bool justListFile)
        {
            return new CatalogPattern
            {
                Category = category,
                Pattern = pattern,
                CheckExtraPath = checkExtraPath,
                Type = type,
                BadRegex = badRegex,
                VeryBadRegex = veryBadRegex,
                GoodRegex = goodRegex,
                LineGrep = lineGrep,
                OnlyBadLines = onlyBadLines,
                RemoveEmptyLines = removeEmptyLines,
                RemoveRegex = removeRegex,
                RemovePath = removePath,
                JustListFile = justListFile,
                CompiledBadRegex = CompileSeparatedRegexes(badRegex),
                CompiledVeryBadRegex = CompileSeparatedRegexes(veryBadRegex),
                CompiledGoodRegex = CompileSeparatedRegexes(goodRegex),
                CompiledLineGrep = CompileSeparatedRegexes(lineGrep),
                CompiledRemoveRegex = CompileSeparatedRegexes(removeRegex),
                CompiledRemovePath = CompileSeparatedRegexes(removePath)
            };
        }

        private static Regex[] CompileSeparatedRegexes(string pattern)
        {
            if (string.IsNullOrEmpty(pattern)) return null;
            var compiled = new List<Regex>();
            foreach (string part in pattern.Split('|'))
            {
                string trimmed = part.Trim().Trim('\'', '"');
                if (trimmed.Length == 0) continue;
                try
                {
                    compiled.Add(new Regex(trimmed, RegexOptions.IgnoreCase, RegexTimeout));
                }
                catch { }
            }
            return compiled.Count > 0 ? compiled.ToArray() : null;
        }

        private static bool TryMatchCompiledRegexes(string text, Regex[] regexes,
            out Regex matchedRegex, out Match match)
        {
            matchedRegex = null;
            match = null;
            if (regexes == null || text == null) return false;
            foreach (Regex regex in regexes)
            {
                try
                {
                    Match candidate = regex.Match(text);
                    if (candidate.Success)
                    {
                        matchedRegex = regex;
                        match = candidate;
                        return true;
                    }
                }
                catch (RegexMatchTimeoutException) { }
            }
            return false;
        }

        private static bool MatchesCompiledRegexes(string text, Regex[] regexes)
        {
            return TryMatchCompiledRegexes(text, regexes, out _, out _);
        }

        private List<RegexEntry> LoadRegexCategories()
        {
            var entries = new List<RegexEntry>();
            string yaml = ReadEmbeddedResource("regexes.yaml");
            if (string.IsNullOrEmpty(yaml)) return entries;

            try
            {
                object parsed = SimpleYamlParser.Parse(yaml);
                Dictionary<string, object> root = SimpleYamlParser.AsMap(parsed);
                List<object> categories = SimpleYamlParser.AsList(
                    SimpleYamlParser.GetValue(root, "regular_expresions"));
                if (categories == null) return entries;

                foreach (object categoryItem in categories)
                {
                    Dictionary<string, object> category =
                        SimpleYamlParser.AsMap(categoryItem);
                    if (category == null) continue;
                    string categoryName = SimpleYamlParser.AsString(
                        SimpleYamlParser.GetValue(category, "name")) ?? "Uncategorized";
                    List<object> regexes = SimpleYamlParser.AsList(
                        SimpleYamlParser.GetValue(category, "regexes"));
                    if (regexes == null) continue;

                    foreach (object regexItem in regexes)
                    {
                        Dictionary<string, object> regex =
                            SimpleYamlParser.AsMap(regexItem);
                        if (regex == null) continue;
                        var entry = new RegexEntry
                        {
                            Name = SimpleYamlParser.AsString(
                                SimpleYamlParser.GetValue(regex, "name")),
                            Pattern = (SimpleYamlParser.AsString(
                                SimpleYamlParser.GetValue(regex, "regex")) ?? "").Trim('\r', '\n'),
                            CaseInsensitive = SimpleYamlParser.AsBool(
                                SimpleYamlParser.GetValue(regex, "caseinsensitive")),
                            FalsePositives = SimpleYamlParser.AsBool(
                                SimpleYamlParser.GetValue(regex, "falsePositives")),
                            ExtraGrep = SimpleYamlParser.AsString(
                                SimpleYamlParser.GetValue(regex, "extra_grep"))
                        };
                        if (entry == null || entry.FalsePositives ||
                            string.IsNullOrWhiteSpace(entry.Pattern))
                            continue;

                        entry.Name = categoryName + "/" + (entry.Name ?? "Unknown");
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

        private List<string> GetRoots()
        {
            if (!string.IsNullOrEmpty(_rootDir))
            {
                string resolvedRoot;
                try
                {
                    resolvedRoot = Path.GetFullPath(_rootDir);
                }
                catch (Exception ex)
                {
                    Logger.Status($"Invalid ROOT_DIR '{_rootDir}': {ex.Message}", "warn");
                    return new List<string>();
                }

                if (!Directory.Exists(resolvedRoot))
                {
                    Logger.Status($"ROOT_DIR does not exist: {resolvedRoot}", "warn");
                    return new List<string>();
                }

                Logger.Status($"Restricting FileAnalysis scan to ROOT_DIR: {resolvedRoot}", "info");
                return new List<string> { resolvedRoot };
            }

            var roots = new List<string>();
            void Add(string path)
            {
                if (!string.IsNullOrEmpty(path) && Directory.Exists(path) &&
                    !roots.Exists(v => v.Equals(path, StringComparison.OrdinalIgnoreCase)))
                    roots.Add(path);
            }

            // Add most-specific roots first so the shared visitedDirs set in
            // CollectScanSnapshot deduplicates overlapping subtrees under SystemDrive.
            Add(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
            Add(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData));
            Add(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
            Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));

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

            Add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
            Add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
            Add(Environment.GetEnvironmentVariable("SystemRoot"));
            Add(Environment.GetEnvironmentVariable("SystemDrive"));

            if (roots.Count > MaxRoots) roots.RemoveRange(MaxRoots, roots.Count - MaxRoots);
            return roots;
        }

        private static readonly HashSet<string> PrunedDirectoryNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "$Recycle.Bin", "Recycle Bin", "System Volume Information",
            "WinSxS", "System32", "SysWOW64", "servicing", "Installer",
            "SoftwareDistribution", "Assembly", "WinStore", "Packages",
            "Windows Defender", "Windows Defender Advanced Threat Protection",
            "node_modules", "Cache", "Code Cache", "GPUCache", "ShaderCache"
        };

        private static readonly HashSet<string> AllowedTextExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".txt", ".text", ".md", ".markdown", ".toml", ".rtf",
            ".cnf", ".conf", ".config", ".json", ".yml", ".yaml", ".xml", ".xaml",
            ".py", ".js", ".html", ".c", ".cpp", ".pl", ".rb", ".smali", ".java", ".php",
            ".bat", ".ps1", ".ini", ".properties", ".env", ".cfg", ".csv"
        };

        private static bool ShouldPruneDirectory(string dirPath)
        {
            string name = Path.GetFileName(dirPath);
            if (string.IsNullOrEmpty(name)) return false;
            if (PrunedDirectoryNames.Contains(name)) return true;

            // Skip .git/objects pack store while keeping .git/config and metadata
            if (name.Equals("objects", StringComparison.OrdinalIgnoreCase) &&
                Path.GetFileName(Path.GetDirectoryName(dirPath) ?? "")
                    .Equals(".git", StringComparison.OrdinalIgnoreCase))
                return true;

            try
            {
                if ((File.GetAttributes(dirPath) & FileAttributes.ReparsePoint) != 0)
                    return true;
            }
            catch
            {
                return true;
            }

            return false;
        }

        private static ScanSnapshot CollectScanSnapshot(IEnumerable<string> roots)
        {
            var snapshot = new ScanSnapshot();
            var visitedDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var seenFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (string root in roots)
            {
                if (snapshot.Files.Count >= MaxFiles && snapshot.Directories.Count >= MaxDirectories)
                    break;
                if (!visitedDirs.Add(root)) continue;

                var pending = new Stack<Tuple<string, int>>();
                pending.Push(Tuple.Create(root, 0));
                int rootDirs = 0;
                int rootFiles = 0;

                while (pending.Count > 0 &&
                       rootDirs < MaxDirectoriesPerRoot &&
                       rootFiles < MaxFilesPerRoot &&
                       (snapshot.Files.Count < MaxFiles || snapshot.Directories.Count < MaxDirectories))
                {
                    Tuple<string, int> item = pending.Pop();
                    if (item.Item2 > MaxDepth) continue;
                    rootDirs++;

                    try
                    {
                        if (snapshot.Files.Count < MaxFiles && rootFiles < MaxFilesPerRoot)
                        {
                            foreach (string file in Directory.GetFiles(item.Item1))
                            {
                                if (file.IndexOf("$Recycle.Bin", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    file.IndexOf("Recycle Bin", StringComparison.OrdinalIgnoreCase) >= 0)
                                    continue;
                                if (!seenFiles.Add(file)) continue;

                                snapshot.Files.Add(file);
                                rootFiles++;

                                string ext = Path.GetExtension(file);
                                if (AllowedTextExtensions.Contains(ext))
                                {
                                    try
                                    {
                                        var info = new FileInfo(file);
                                        if (info.Exists && info.Length > 0 && info.Length <= MaxRegexFileSize)
                                            snapshot.TextFiles.Add(file);
                                    }
                                    catch { }
                                }

                                if (snapshot.Files.Count >= MaxFiles || rootFiles >= MaxFilesPerRoot)
                                    break;
                            }
                        }

                        if (item.Item2 < MaxDepth)
                        {
                            foreach (string dir in Directory.GetDirectories(item.Item1))
                            {
                                if (ShouldPruneDirectory(dir)) continue;
                                if (!visitedDirs.Add(dir)) continue;

                                if (snapshot.Directories.Count < MaxDirectories)
                                    snapshot.Directories.Add(dir);
                                pending.Push(Tuple.Create(dir, item.Item2 + 1));
                            }
                        }
                    }
                    catch { }
                }
            }

            return snapshot;
        }

        private int FindCatalogMatches(GraphBuilder graph, ScanSnapshot snapshot,
            IEnumerable<CatalogPattern> patterns)
        {
            int matchCount = 0;
            var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string currentUserId = graph.NewId("user", Environment.UserName);

            var exactFileMap = new Dictionary<string, List<CatalogPattern>>(StringComparer.OrdinalIgnoreCase);
            var exactDirMap = new Dictionary<string, List<CatalogPattern>>(StringComparer.OrdinalIgnoreCase);
            var wildcardFilePatterns = new List<Tuple<CatalogPattern, Regex>>();
            var wildcardDirPatterns = new List<Tuple<CatalogPattern, Regex>>();
            var extraFilePatterns = new List<Tuple<CatalogPattern, Regex>>();
            var extraDirPatterns = new List<Tuple<CatalogPattern, Regex>>();
            IndexCatalogPatterns(patterns, exactFileMap, exactDirMap,
                wildcardFilePatterns, wildcardDirPatterns, extraFilePatterns, extraDirPatterns);

            var candidates = new List<Tuple<string, bool>>(snapshot.Files.Count + snapshot.Directories.Count);
            foreach (string file in snapshot.Files)
                candidates.Add(Tuple.Create(file, false));
            foreach (string directory in snapshot.Directories)
                candidates.Add(Tuple.Create(directory, true));

            foreach (Tuple<string, bool> candidate in candidates)
            {
                string file = candidate.Item1;
                bool isDirectory = candidate.Item2;
                string fileName = Path.GetFileName(file);
                string normalizedPath = null;

                var matchedCatalogs = new List<CatalogPattern>();
                var exactMap = isDirectory ? exactDirMap : exactFileMap;
                if (!string.IsNullOrEmpty(fileName) && exactMap.TryGetValue(fileName, out var exactList))
                    matchedCatalogs.AddRange(exactList);

                if (!string.IsNullOrEmpty(fileName))
                {
                    foreach (var wp in (isDirectory ? wildcardDirPatterns : wildcardFilePatterns))
                    {
                        try
                        {
                            if (wp.Item2.IsMatch(fileName))
                                matchedCatalogs.Add(wp.Item1);
                        }
                        catch (RegexMatchTimeoutException) { }
                    }
                }

                var extraList = isDirectory ? extraDirPatterns : extraFilePatterns;
                if (extraList.Count > 0)
                {
                    normalizedPath = file.Replace('\\', '/');
                    foreach (var ep in extraList)
                    {
                        try
                        {
                            if (ep.Item2.IsMatch(normalizedPath))
                                matchedCatalogs.Add(ep.Item1);
                        }
                        catch (RegexMatchTimeoutException) { }
                    }
                }

                foreach (CatalogPattern catalog in matchedCatalogs)
                {
                    if (matchCount >= MaxCatalogMatches) break;
                    if (!seenPaths.Add(file)) continue;
                    if (MatchesCompiledRegexes(file, catalog.CompiledRemovePath))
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
                    _consoleMatchDetails.Add(new ConsoleMatchDetail
                    {
                        Check = "FileAnalysisCatalog",
                        Pattern = catalog.Pattern,
                        PathRegex = catalog.CheckExtraPath,
                        LineSamples = lineMatches.Samples
                    });
                    Logger.Status($"Sensitive file match: {catalog.Category} -> {file}", "finding");
                    matchCount++;
                }
                if (matchCount >= MaxCatalogMatches) break;
            }

            return matchCount;
        }

        private sealed class CatalogLineMatches
        {
            public bool HasMatch;
            public int MatchCount;
            public readonly List<LineMatchSample> Samples = new List<LineMatchSample>();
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
                if (!info.Exists || info.Length <= 0 || info.Length > MaxCatalogFileSize)
                    return result;

                int lineNumber = 0;
                foreach (string rawLine in File.ReadLines(path))
                {
                    lineNumber++;
                    string line = rawLine;
                    if (catalog.RemoveEmptyLines && string.IsNullOrWhiteSpace(line))
                        continue;
                    if (MatchesCompiledRegexes(line, catalog.CompiledRemoveRegex))
                        continue;

                    Regex matchedLineGrepRegex = null;
                    Match lineGrepMatch = null;
                    if (catalog.CompiledLineGrep != null &&
                        !TryMatchCompiledRegexes(line, catalog.CompiledLineGrep, out matchedLineGrepRegex, out lineGrepMatch))
                        continue;

                    Regex matchedBadRegex = null;
                    Match badMatch = null;
                    bool hasBad = TryMatchCompiledRegexes(line, catalog.CompiledBadRegex, out matchedBadRegex, out badMatch) ||
                                  TryMatchCompiledRegexes(line, catalog.CompiledVeryBadRegex, out matchedBadRegex, out badMatch);

                    if (catalog.OnlyBadLines && !hasBad)
                        continue;

                    Regex matchedGoodRegex = null;
                    Match goodMatchObj = null;
                    bool goodMatch = TryMatchCompiledRegexes(line, catalog.CompiledGoodRegex, out matchedGoodRegex, out goodMatchObj);

                    if (hasBad || catalog.BadRegex == null &&
                        catalog.VeryBadRegex == null &&
                        catalog.LineGrep == null ||
                        goodMatch)
                    {
                        result.MatchCount++;
                        result.HasMatch = true;
                        if (result.Samples.Count < MaxConsoleLineSamples)
                        {
                            Regex sampleRegex = matchedBadRegex ?? matchedGoodRegex ?? matchedLineGrepRegex;
                            Match sampleMatch = badMatch ?? goodMatchObj ?? lineGrepMatch;
                            if (sampleRegex != null && sampleMatch != null)
                            {
                                result.Samples.Add(new LineMatchSample
                                {
                                    LineNumber = lineNumber,
                                    Pattern = sampleRegex.ToString(),
                                    MatchedValue = sampleMatch.Value,
                                    MatchIndex = sampleMatch.Index,
                                    LineText = line
                                });
                            }
                        }
                        if (result.MatchCount >= 50) break;
                    }
                }
            }
            catch { }
            return result;
        }

        private static string ExtractRequiredLiteral(string pattern)
        {
            if (string.IsNullOrEmpty(pattern)) return null;

            int parenDepth = 0;
            bool inCharClass = false;
            var current = new System.Text.StringBuilder();
            string best = null;

            void Flush()
            {
                if (current.Length >= 3 && (best == null || current.Length > best.Length))
                    best = current.ToString();
                current.Clear();
            }

            for (int i = 0; i < pattern.Length; i++)
            {
                char c = pattern[i];
                if (c == '\\')
                {
                    if (i + 1 < pattern.Length && parenDepth == 0 && !inCharClass)
                    {
                        char next = pattern[i + 1];
                        if ((next == '.' || next == '-' || next == '/' || next == ':') &&
                            !IsQuantifierOptional(pattern, i + 2))
                        {
                            current.Append(next);
                            i++;
                            continue;
                        }
                    }
                    Flush();
                    i++;
                    continue;
                }

                if (inCharClass)
                {
                    if (c == ']') inCharClass = false;
                    Flush();
                    continue;
                }

                if (c == '[')
                {
                    inCharClass = true;
                    Flush();
                    continue;
                }

                if (c == '(')
                {
                    parenDepth++;
                    Flush();
                    continue;
                }

                if (c == ')')
                {
                    if (parenDepth > 0) parenDepth--;
                    Flush();
                    continue;
                }

                if (c == '|' && parenDepth == 0)
                {
                    // Top-level alternation means no single branch literal is guaranteed
                    return null;
                }

                if (parenDepth == 0 &&
                    ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                     c == '-' || c == '_' || c == ':' || c == '/'))
                {
                    if (IsQuantifierOptional(pattern, i + 1))
                    {
                        Flush();
                        continue;
                    }
                    current.Append(c);
                }
                else
                {
                    Flush();
                }
            }

            Flush();
            return best;
        }

        private static bool IsQuantifierOptional(string pattern, int nextIndex)
        {
            if (nextIndex >= pattern.Length) return false;
            char q = pattern[nextIndex];
            if (q == '?' || q == '*') return true;
            if (q == '{' && nextIndex + 1 < pattern.Length && pattern[nextIndex + 1] == '0')
                return true;
            return false;
        }

        private int ScanRegexes(GraphBuilder graph, IReadOnlyList<string> textFiles,
            IEnumerable<RegexEntry> regexEntries)
        {
            string currentUserId = graph.NewId("user", Environment.UserName);
            var compiled = new List<CompiledRegexRule>();

            foreach (RegexEntry entry in regexEntries)
            {
                try
                {
                    var options = entry.CaseInsensitive ? RegexOptions.IgnoreCase : RegexOptions.None;
                    Regex extraRegex = null;
                    if (!string.IsNullOrEmpty(entry.ExtraGrep))
                    {
                        string extra = entry.ExtraGrep
                            .Replace("-Ev ", "")
                            .Replace("-ev ", "")
                            .Trim()
                            .Trim('\'', '"');
                        if (!string.IsNullOrEmpty(extra))
                        {
                            try { extraRegex = new Regex(extra, RegexOptions.IgnoreCase, RegexTimeout); }
                            catch { }
                        }
                    }

                    compiled.Add(new CompiledRegexRule
                    {
                        Entry = entry,
                        PatternRegex = new Regex(entry.Pattern, options, RegexTimeout),
                        ExtraGrepRegex = extraRegex,
                        RequiredLiteral = ExtractRequiredLiteral(entry.Pattern),
                        LiteralComparison = entry.CaseInsensitive
                            ? StringComparison.OrdinalIgnoreCase
                            : StringComparison.Ordinal
                    });
                }
                catch { }
            }

            var allMatches = new List<RegexMatchResult>();
            var mergeLock = new object();
            int totalFound = 0;

            Parallel.ForEach(
                textFiles,
                () => new List<RegexMatchResult>(),
                (file, loopState, localMatches) =>
                {
                    if (Volatile.Read(ref totalFound) >= MaxRegexMatches)
                    {
                        loopState.Stop();
                        return localMatches;
                    }

                    var lines = ReadScannableLines(file);
                    if (lines == null || lines.Count == 0) return localMatches;

                    foreach (CompiledRegexRule rule in compiled)
                    {
                        if (Volatile.Read(ref totalFound) >= MaxRegexMatches) break;

                        Match matchedObj = null;
                        int matchedLineNumber = 0;
                        string matchedLineText = null;
                        foreach (ScannableLine line in lines)
                        {
                            if (rule.RequiredLiteral != null &&
                                line.Text.IndexOf(rule.RequiredLiteral, rule.LiteralComparison) < 0)
                                continue;

                            Match candidate;
                            try
                            {
                                candidate = rule.PatternRegex.Match(line.Text);
                                if (!candidate.Success) continue;
                            }
                            catch (RegexMatchTimeoutException)
                            {
                                continue;
                            }

                            if (rule.ExtraGrepRegex != null)
                            {
                                try
                                {
                                    if (rule.ExtraGrepRegex.IsMatch(line.Text)) continue;
                                }
                                catch (RegexMatchTimeoutException) { }
                            }

                            matchedObj = candidate;
                            matchedLineNumber = line.LineNumber;
                            matchedLineText = line.Text;
                            break;
                        }

                        if (matchedObj == null) continue;

                        localMatches.Add(new RegexMatchResult
                        {
                            File = file,
                            SecretCategory = rule.Entry.Name,
                            Pattern = rule.Entry.Pattern,
                            LineNumber = matchedLineNumber,
                            MatchedValue = matchedObj.Value,
                            MatchIndex = matchedObj.Index,
                            LineText = matchedLineText
                        });
                        if (Interlocked.Increment(ref totalFound) >= MaxRegexMatches)
                            break;
                    }

                    return localMatches;
                },
                localMatches =>
                {
                    if (localMatches.Count == 0) return;
                    lock (mergeLock)
                    {
                        allMatches.AddRange(localMatches);
                    }
                });

            allMatches.Sort((a, b) =>
            {
                int cmp = StringComparer.OrdinalIgnoreCase.Compare(a.File, b.File);
                return cmp != 0 ? cmp : StringComparer.Ordinal.Compare(a.SecretCategory, b.SecretCategory);
            });

            int matchCount = 0;
            foreach (RegexMatchResult match in allMatches)
            {
                if (matchCount >= MaxRegexMatches) break;
                string fileId = graph.NewId("sensfile", match.File);
                graph.AddNode(fileId, new[] { "PHSensitiveFile" }, new Dictionary<string, object>
                {
                    { "name", $"FILE:{Path.GetFileName(match.File)}@{graph.Hostname}" },
                    { "file_path", match.File },
                    { "hostname", graph.Hostname }
                });
                graph.AddEdge(currentUserId, fileId, "PHContainsSecret",
                    new Dictionary<string, object>
                    {
                        { "source", "PEASS regexes.yaml" },
                        { "secret_category", match.SecretCategory }
                    });
                graph.AddFinding("FileAnalysisRegex", "HIGH",
                    $"PEASS regex matched secret category '{match.SecretCategory}' in {match.File}",
                    "Review and rotate the discovered secret if it is valid.");
                _consoleMatchDetails.Add(new ConsoleMatchDetail
                {
                    Check = "FileAnalysisRegex",
                    Pattern = match.Pattern,
                    LineSamples = new List<LineMatchSample>
                    {
                        new LineMatchSample
                        {
                            LineNumber = match.LineNumber,
                            MatchedValue = match.MatchedValue,
                            MatchIndex = match.MatchIndex,
                            LineText = match.LineText
                        }
                    }
                });
                Logger.Status($"Secret pattern match: {match.SecretCategory} -> {match.File}", "finding");
                matchCount++;
            }

            return matchCount;
        }

        private static List<ScannableLine> ReadScannableLines(string file)
        {
            var lines = new List<ScannableLine>();
            try
            {
                int lineNumber = 0;
                foreach (string line in File.ReadLines(file))
                {
                    lineNumber++;
                    if (line.IndexOf('\0') >= 0) return null;
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    if (line.Length > MaxLineLength) continue;
                    lines.Add(new ScannableLine(lineNumber, line));
                }
            }
            catch
            {
                return null;
            }
            return lines;
        }

        private static void PrintConsoleMatchDetail(ConsoleMatchDetail detail)
        {
            Console.ForegroundColor = ConsoleColor.DarkGray;
            try
            {
                if (!string.IsNullOrWhiteSpace(detail.Pattern))
                    Console.WriteLine($"    Pattern: {FormatConsoleSnippet(detail.Pattern)}");
                if (!string.IsNullOrWhiteSpace(detail.PathRegex) &&
                    !string.Equals(detail.PathRegex, detail.Pattern, StringComparison.Ordinal))
                    Console.WriteLine($"    Path Regex: {FormatConsoleSnippet(detail.PathRegex)}");

                if (detail.LineSamples != null)
                {
                    foreach (LineMatchSample sample in detail.LineSamples)
                    {
                        string matchedValue = FormatConsoleSnippet(sample.MatchedValue);
                        string lineSnippet = FormatConsoleLineSnippet(
                            sample.LineText, sample.MatchIndex, sample.MatchedValue?.Length ?? 0);

                        if (!string.IsNullOrWhiteSpace(sample.Pattern))
                            Console.WriteLine(
                                $"    Match (line {sample.LineNumber}, regex '{FormatConsoleSnippet(sample.Pattern)}'): {matchedValue}");
                        else
                            Console.WriteLine($"    Match (line {sample.LineNumber}): {matchedValue}");

                        if (!string.IsNullOrEmpty(lineSnippet) &&
                            !string.Equals(lineSnippet, matchedValue, StringComparison.Ordinal))
                            Console.WriteLine($"    Line: {lineSnippet}");
                    }
                }
            }
            finally
            {
                Console.ResetColor();
            }
        }

        private static string SanitizeForConsole(string text)
        {
            if (string.IsNullOrEmpty(text)) return string.Empty;
            char[] chars = text.ToCharArray();
            for (int i = 0; i < chars.Length; i++)
            {
                if (char.IsControl(chars[i]))
                    chars[i] = ' ';
            }
            return new string(chars);
        }

        private static string FormatConsoleSnippet(string text, int maxLength = MaxConsoleValueLength)
        {
            string clean = SanitizeForConsole(text).Trim();
            if (clean.Length <= maxLength) return clean;
            return clean.Substring(0, maxLength - 3) + "...";
        }

        private static string FormatConsoleLineSnippet(string lineText, int matchIndex, int matchLength,
            int maxLength = MaxConsoleValueLength)
        {
            if (string.IsNullOrEmpty(lineText)) return string.Empty;
            string clean = SanitizeForConsole(lineText);
            if (clean.Length <= maxLength) return clean.Trim();

            int safeIndex = Math.Max(0, Math.Min(matchIndex, clean.Length));
            int contextBefore = Math.Max(0, (maxLength - Math.Min(matchLength, maxLength / 2)) / 2);
            int start = Math.Max(0, safeIndex - contextBefore);
            int length = Math.Min(maxLength, clean.Length - start);
            string slice = clean.Substring(start, length).Trim();
            if (start > 0) slice = "..." + slice;
            if (start + length < clean.Length) slice += "...";
            return slice;
        }

        private static void IndexCatalogPatterns(
            IEnumerable<CatalogPattern> patterns,
            IDictionary<string, List<CatalogPattern>> exactFileMap,
            IDictionary<string, List<CatalogPattern>> exactDirMap,
            ICollection<Tuple<CatalogPattern, Regex>> wildcardFilePatterns,
            ICollection<Tuple<CatalogPattern, Regex>> wildcardDirPatterns,
            ICollection<Tuple<CatalogPattern, Regex>> extraFilePatterns,
            ICollection<Tuple<CatalogPattern, Regex>> extraDirPatterns)
        {
            foreach (CatalogPattern catalog in patterns)
            {
                bool isDirPattern = string.Equals(catalog.Type, "d", StringComparison.OrdinalIgnoreCase);
                if (!string.IsNullOrEmpty(catalog.CheckExtraPath))
                {
                    try
                    {
                        var regex = new Regex(catalog.CheckExtraPath, RegexOptions.IgnoreCase, RegexTimeout);
                        (isDirPattern ? extraDirPatterns : extraFilePatterns).Add(Tuple.Create(catalog, regex));
                    }
                    catch { }
                    continue;
                }

                if (string.IsNullOrEmpty(catalog.Pattern)) continue;
                if (catalog.Pattern.IndexOf('*') >= 0 || catalog.Pattern.IndexOf('?') >= 0)
                {
                    try
                    {
                        string escaped = Regex.Escape(catalog.Pattern).Replace("\\*", ".*").Replace("\\?", ".");
                        var regex = new Regex("^" + escaped + "$", RegexOptions.IgnoreCase, RegexTimeout);
                        (isDirPattern ? wildcardDirPatterns : wildcardFilePatterns).Add(Tuple.Create(catalog, regex));
                    }
                    catch { }
                    continue;
                }

                var map = isDirPattern ? exactDirMap : exactFileMap;
                if (!map.TryGetValue(catalog.Pattern, out var list))
                {
                    list = new List<CatalogPattern>();
                    map[catalog.Pattern] = list;
                }
                list.Add(catalog);
            }
        }
    }
}
