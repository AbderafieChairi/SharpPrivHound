using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    public class PowerShell4104Collector : ICollector
    {
        public string Name => "PowerShell4104";

        private const string Channel = "Microsoft-Windows-PowerShell/Operational";
        private const int TargetEventId = 4104;
        private const int MaxScripts = 500;
        private const int MaxRegexMatchesPerScript = 50;
        private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);

        private readonly bool _fetchScript;
        private readonly string _saveScriptPath;
        private readonly List<ConsoleScriptDetail> _consoleDetails = new List<ConsoleScriptDetail>();
        private readonly List<ScriptSummary> _allScriptSummaries = new List<ScriptSummary>();

        public PowerShell4104Collector(IReadOnlyDictionary<string, string> extraOptions = null)
        {
            if (extraOptions != null)
            {
                if (extraOptions.TryGetValue("FETCH_SCRIPT", out string val))
                {
                    _fetchScript = val.Equals("TRUE", StringComparison.OrdinalIgnoreCase) ||
                                   val.Equals("1", StringComparison.Ordinal);
                }
                if (extraOptions.TryGetValue("SAVE_SCRIPT", out string savePath) &&
                    !string.IsNullOrWhiteSpace(savePath))
                {
                    _saveScriptPath = savePath.Trim();
                }
            }
        }

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Collecting PowerShell 4104 script-block events and scanning for secrets...", "info");

            var pending = new Dictionary<string, ScriptGroup>();
            var scripts = new Dictionary<string, ReconstructedScript>();
            var executions = new List<ExecutionInfo>();
            long treated = 0;

            string xpath = $"*[System[(EventID={TargetEventId})]]";
            EventLogQuery query;
            try
            {
                query = new EventLogQuery(Channel, PathType.LogName, xpath);
            }
            catch (Exception ex)
            {
                Logger.Status($"Cannot open PowerShell log: {ex.Message}", "warn");
                return;
            }

            try
            {
                using (var reader = new EventLogReader(query))
                {
                    EventRecord ev;
                    while ((ev = reader.ReadEvent()) != null)
                    {
                        using (ev)
                        {
                            treated++;
                            if (ev.Properties.Count < 4) continue;

                            string sbId = ev.Properties[3].Value?.ToString() ?? "";
                            if (sbId.Length == 0) continue;

                            int msgNum = TryInt(ev.Properties[0].Value, 1);
                            int msgTotal = TryInt(ev.Properties[1].Value, 1);
                            string text = ev.Properties[2].Value?.ToString() ?? "";
                            string path = ev.Properties.Count > 4
                                ? ev.Properties[4].Value?.ToString() : null;
                            if (string.IsNullOrEmpty(path)) path = null;

                            string host = ev.MachineName ?? "";
                            string user = ev.UserId?.Value;
                            string pid = ev.ProcessId?.ToString();
                            DateTime? ts = ev.TimeCreated?.ToUniversalTime();

                            string key = host + "|" + sbId;
                            ScriptGroup g;
                            if (!pending.TryGetValue(key, out g))
                            {
                                g = new ScriptGroup
                                {
                                    ScriptBlockId = sbId,
                                    Hostname = host,
                                    Path = path,
                                    UserId = user,
                                    ProcessId = pid,
                                    MessageTotal = msgTotal,
                                    StartTime = ts,
                                    EndTime = ts
                                };
                                pending[key] = g;
                            }

                            g.Chunks[msgNum] = text;
                            if (msgTotal > 0) g.MessageTotal = msgTotal;
                            g.EndTime = ts;
                            if (g.Path == null) g.Path = path;
                            if (g.UserId == null) g.UserId = user;

                            if (g.Chunks.Count >= g.MessageTotal)
                            {
                                FlushGroup(g, true, scripts, executions);
                                pending.Remove(key);
                            }
                        }

                        if (scripts.Count >= MaxScripts) break;
                    }
                }
            }
            catch (UnauthorizedAccessException)
            {
                Logger.Status("4104: Access denied. Run as Administrator or Event Log Readers member.", "warn");
                return;
            }
            catch (EventLogNotFoundException ex)
            {
                Logger.Status($"4104: Log not found: {ex.Message}", "warn");
                return;
            }
            catch (Exception ex)
            {
                Logger.Status($"4104: Event read error: {ex.Message}", "warn");
            }

            foreach (var g in pending.Values)
            {
                if (scripts.Count >= MaxScripts) break;
                FlushGroup(g, false, scripts, executions);
            }

            int rawCount = scripts.Count;
            DeduplicateByPath(scripts, executions);

            Logger.Status($"4104: scanned {treated} events, {rawCount} raw script blocks, " +
                          $"{scripts.Count} unique scripts (after path grouping), " +
                          $"{executions.Count} executions", "info");

            var regexRules = LoadPasswordRegexes();
            int totalFindings = 0;
            string currentUserId = graph.NewId("user", Environment.UserName);

            foreach (var kvp in scripts)
            {
                string hash = kvp.Key;
                ReconstructedScript script = kvp.Value;

                string scriptNodeId = graph.NewId("ps4104script", hash);
                graph.AddNode(scriptNodeId, new[] { "PHPowerShellScript" },
                    new Dictionary<string, object>
                    {
                        { "name", $"PS4104:{hash.Substring(0, 12)}@{graph.Hostname}" },
                        { "script_hash", hash },
                        { "script_length", script.Text.Length },
                        { "execution_count", script.ExecutionCount },
                        { "first_seen", script.FirstSeen?.ToString("o") },
                        { "first_hostname", script.FirstHostname },
                        { "first_path", script.FirstPath },
                        { "is_complete", script.IsComplete },
                        { "hostname", graph.Hostname }
                    });
                graph.AddEdge(currentUserId, scriptNodeId, "PHCanObserveScript");

                var matches = ScanScript(script.Text, regexRules);
                var consoleDetail = new ConsoleScriptDetail
                {
                    Hash = hash,
                    ScriptLength = script.Text.Length,
                    ExecutionCount = script.ExecutionCount,
                    FirstPath = script.FirstPath,
                    ScriptText = _fetchScript ? script.Text : null,
                    Matches = new List<string>()
                };

                foreach (var match in matches)
                {
                    totalFindings++;

                    string findingNodeId = graph.NewId("ps4104finding",
                        hash + "|" + match.RuleName + "|" + match.MatchedValue.GetHashCode());
                    graph.AddNode(findingNodeId, new[] { "PHScriptFinding" },
                        new Dictionary<string, object>
                        {
                            { "name", $"SCRIPTFINDING:{match.RuleName}@{graph.Hostname}" },
                            { "rule_category", match.Category },
                            { "rule_name", match.RuleName },
                            { "matched_value_preview", Truncate(match.MatchedValue, 80) },
                            { "line_number", match.LineNumber },
                            { "script_hash", hash },
                            { "hostname", graph.Hostname }
                        });

                    graph.AddEdge(scriptNodeId, findingNodeId, "PHContainsSecret",
                        new Dictionary<string, object>
                        {
                            { "source", "4104 script-block + regexes.yaml" },
                            { "secret_category", match.Category }
                        });

                    string severity = match.Category.StartsWith("Hashed Passwords",
                        StringComparison.OrdinalIgnoreCase) ||
                        match.Category.StartsWith("APIs", StringComparison.OrdinalIgnoreCase)
                            ? "HIGH" : "MEDIUM";

                    graph.AddFinding("PS4104Secret", severity,
                        $"[{match.Category}/{match.RuleName}] found in script {hash.Substring(0, 12)} " +
                        $"(line {match.LineNumber}, exec count: {script.ExecutionCount})",
                        "Review the full script text for credential/key exposure. " +
                        "Use -e FETCH_SCRIPT=TRUE with -f console to see full scripts.");

                    consoleDetail.Matches.Add(
                        $"[{match.Category}/{match.RuleName}] line {match.LineNumber}: " +
                        Truncate(match.MatchedValue, 60));
                }

                if (consoleDetail.Matches.Count > 0 || _fetchScript)
                    _consoleDetails.Add(consoleDetail);

                _allScriptSummaries.Add(new ScriptSummary
                {
                    Hash = hash,
                    FirstPath = script.FirstPath,
                    ExecutionCount = script.ExecutionCount,
                    ScriptLength = script.Text.Length,
                    MatchCount = matches.Count,
                    IsComplete = script.IsComplete
                });
            }

            if (!string.IsNullOrEmpty(_saveScriptPath))
                SaveScriptsToDisk(scripts);

            Logger.Status($"4104: {totalFindings} secret/password finding(s) across {scripts.Count} script(s)",
                totalFindings > 0 ? "finding" : "info");
        }

        public void PrintConsole(GraphBuilder graph)
        {
            Logger.ConsoleSection(Name);

            if (_allScriptSummaries.Count > 0)
            {
                Console.ForegroundColor = ConsoleColor.White;
                Console.WriteLine($"  === Unique PowerShell Scripts ({_allScriptSummaries.Count}) ===");
                Console.ResetColor();
                foreach (var s in _allScriptSummaries)
                {
                    ConsoleColor color = s.MatchCount > 0 ? ConsoleColor.Yellow : ConsoleColor.Gray;
                    Console.ForegroundColor = color;
                    string scriptName = !string.IsNullOrEmpty(s.FirstPath)
                        ? Path.GetFileName(s.FirstPath) : "(interactive)";
                    Console.WriteLine($"  {s.Hash.Substring(0, 16)}  {scriptName,-30} " +
                                    $"len={s.ScriptLength,6}  exec={s.ExecutionCount,3}  " +
                                    $"matches={s.MatchCount}" +
                                    (s.IsComplete ? "" : "  [INCOMPLETE]"));
                    Console.ResetColor();
                }
                Console.WriteLine();
            }

            var findings = graph.GetCollectorFindings();
            if (findings.Count == 0 && _consoleDetails.Count == 0 && _allScriptSummaries.Count == 0)
            {
                Logger.ConsoleResult("No findings.", false);
                return;
            }

            int shown = 0;
            foreach (var finding in findings)
            {
                if (shown >= 250) break;
                Console.ForegroundColor =
                    finding.Severity.Equals("HIGH", StringComparison.OrdinalIgnoreCase)
                        ? ConsoleColor.Yellow
                        : finding.Severity.Equals("MEDIUM", StringComparison.OrdinalIgnoreCase)
                            ? ConsoleColor.Cyan
                            : ConsoleColor.Gray;
                Console.WriteLine($"  [{finding.Severity}] {finding.Check}: {finding.Description}");
                Console.ResetColor();
                shown++;
            }

            if (_consoleDetails.Count > 0)
            {
                Console.WriteLine();
                Console.ForegroundColor = ConsoleColor.White;
                Console.WriteLine("  === 4104 Script Details (FETCH_SCRIPT=TRUE) ===");
                Console.ResetColor();

                foreach (var detail in _consoleDetails)
                {
                    Console.ForegroundColor = ConsoleColor.White;
                    Console.WriteLine($"\n  Script: {detail.Hash.Substring(0, 16)}...");
                    Console.ResetColor();
                    Console.WriteLine($"    Length: {detail.ScriptLength} chars | " +
                                    $"Executions: {detail.ExecutionCount} | " +
                                    $"Path: {detail.FirstPath ?? "(none)"}");

                    if (detail.Matches.Count > 0)
                    {
                        Console.ForegroundColor = ConsoleColor.Yellow;
                        Console.WriteLine($"    Matches ({detail.Matches.Count}):");
                        Console.ResetColor();
                        foreach (string m in detail.Matches)
                            Console.WriteLine($"      {m}");
                    }

                    if (detail.ScriptText != null)
                    {
                        Console.ForegroundColor = ConsoleColor.DarkGray;
                        Console.WriteLine("    --- Script Text ---");
                        string[] lines = detail.ScriptText.Split(new[] { "\r\n", "\n" },
                            StringSplitOptions.None);
                        for (int i = 0; i < lines.Length && i < 200; i++)
                        {
                            string line = lines[i].Length > 200
                                ? lines[i].Substring(0, 200) + "..."
                                : lines[i];
                            Console.WriteLine($"    {i + 1,4}: {line}");
                        }
                        if (lines.Length > 200)
                            Console.WriteLine($"    ... ({lines.Length - 200} more lines)");
                        Console.WriteLine("    --- End Script ---");
                        Console.ResetColor();
                    }
                }
            }
        }

        private void SaveScriptsToDisk(Dictionary<string, ReconstructedScript> scripts)
        {
            try
            {
                string fullPath = Path.GetFullPath(_saveScriptPath);
                Directory.CreateDirectory(fullPath);

                int saved = 0;
                foreach (var kvp in scripts)
                {
                    string hash = kvp.Key;
                    ReconstructedScript script = kvp.Value;
                    string fileName = hash + ".txt";
                    File.WriteAllText(Path.Combine(fullPath, fileName), script.Text,
                        Encoding.UTF8);
                    saved++;
                }

                Logger.Status($"4104: saved {saved} script(s) to {fullPath}", "info");
            }
            catch (Exception ex)
            {
                Logger.Status($"4104: failed to save scripts to '{_saveScriptPath}': {ex.Message}", "warn");
            }
        }

        private static void DeduplicateByPath(
            Dictionary<string, ReconstructedScript> scripts,
            List<ExecutionInfo> executions)
        {
            var byPath = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            foreach (var kvp in scripts)
            {
                string path = kvp.Value.FirstPath;
                if (string.IsNullOrEmpty(path)) continue;
                List<string> hashes;
                if (!byPath.TryGetValue(path, out hashes))
                {
                    hashes = new List<string>();
                    byPath[path] = hashes;
                }
                hashes.Add(kvp.Key);
            }

            var hashesToRemove = new HashSet<string>();
            foreach (var kvp in byPath)
            {
                List<string> hashes = kvp.Value;
                if (hashes.Count <= 1) continue;

                string longestHash = null;
                int longestLen = -1;
                foreach (string h in hashes)
                {
                    int len = scripts[h].Text.Length;
                    if (len > longestLen)
                    {
                        longestLen = len;
                        longestHash = h;
                    }
                }

                ReconstructedScript keeper = scripts[longestHash];
                foreach (string h in hashes)
                {
                    if (h == longestHash) continue;
                    ReconstructedScript child = scripts[h];
                    keeper.ExecutionCount += child.ExecutionCount;
                    if (keeper.FirstSeen == null ||
                        (child.FirstSeen != null && child.FirstSeen < keeper.FirstSeen))
                        keeper.FirstSeen = child.FirstSeen;
                    hashesToRemove.Add(h);
                }
            }

            foreach (string h in hashesToRemove)
            {
                scripts.Remove(h);
                executions.RemoveAll(e => e.Hash == h);
            }
        }

        private static void FlushGroup(ScriptGroup g, bool isComplete,
            Dictionary<string, ReconstructedScript> scripts,
            List<ExecutionInfo> executions)
        {
            string text = string.Concat(
                g.Chunks.OrderBy(c => c.Key).Select(c => c.Value));
            string hash = Sha256(text);

            ReconstructedScript existing;
            if (scripts.TryGetValue(hash, out existing))
            {
                existing.ExecutionCount++;
            }
            else
            {
                scripts[hash] = new ReconstructedScript
                {
                    Hash = hash,
                    Text = text,
                    FirstSeen = g.StartTime,
                    FirstHostname = g.Hostname,
                    FirstPath = g.Path,
                    ExecutionCount = 1,
                    IsComplete = isComplete
                };
            }

            executions.Add(new ExecutionInfo
            {
                Hash = hash,
                ScriptBlockId = g.ScriptBlockId,
                Hostname = g.Hostname,
                UserId = g.UserId,
                StartTime = g.StartTime
            });
        }

        private List<RegexRule> LoadPasswordRegexes()
        {
            var rules = new List<RegexRule>();
            string yaml = ReadEmbeddedResource("regexes.yaml");
            if (string.IsNullOrEmpty(yaml)) return rules;

            try
            {
                object parsed = SimpleYamlParser.Parse(yaml);
                Dictionary<string, object> root = SimpleYamlParser.AsMap(parsed);
                List<object> categories = SimpleYamlParser.AsList(
                    SimpleYamlParser.GetValue(root, "regular_expresions"));
                if (categories == null) return rules;

                foreach (object categoryItem in categories)
                {
                    Dictionary<string, object> category = SimpleYamlParser.AsMap(categoryItem);
                    if (category == null) continue;
                    string categoryName = SimpleYamlParser.AsString(
                        SimpleYamlParser.GetValue(category, "name")) ?? "Uncategorized";
                    List<object> regexes = SimpleYamlParser.AsList(
                        SimpleYamlParser.GetValue(category, "regexes"));
                    if (regexes == null) continue;

                    foreach (object regexItem in regexes)
                    {
                        Dictionary<string, object> regex = SimpleYamlParser.AsMap(regexItem);
                        if (regex == null) continue;
                        string name = SimpleYamlParser.AsString(
                            SimpleYamlParser.GetValue(regex, "name"));
                        string pattern = (SimpleYamlParser.AsString(
                            SimpleYamlParser.GetValue(regex, "regex")) ?? "").Trim('\r', '\n');
                        bool caseInsensitive = SimpleYamlParser.AsBool(
                            SimpleYamlParser.GetValue(regex, "caseinsensitive"));
                        bool falsePositives = SimpleYamlParser.AsBool(
                            SimpleYamlParser.GetValue(regex, "falsePositives"));

                        if (falsePositives || string.IsNullOrWhiteSpace(pattern))
                            continue;

                        try
                        {
                            var options = RegexOptions.Compiled;
                            if (caseInsensitive)
                                options |= RegexOptions.IgnoreCase;

                            rules.Add(new RegexRule
                            {
                                Category = categoryName,
                                Name = name ?? "Unknown",
                                Compiled = new Regex(pattern, options, RegexTimeout)
                            });
                        }
                        catch
                        {
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"4104: Could not load regexes.yaml: {ex.Message}", "warn");
            }

            return rules;
        }

        private List<RegexMatch> ScanScript(string scriptText, List<RegexRule> rules)
        {
            var results = new List<RegexMatch>();
            if (string.IsNullOrEmpty(scriptText) || rules.Count == 0)
                return results;

            string[] lines = scriptText.Split(new[] { "\r\n", "\n" },
                StringSplitOptions.None);

            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i];
                if (line.Length == 0) continue;

                foreach (var rule in rules)
                {
                    try
                    {
                        Match m = rule.Compiled.Match(line);
                        if (m.Success)
                        {
                            results.Add(new RegexMatch
                            {
                                Category = rule.Category,
                                RuleName = rule.Name,
                                LineNumber = i + 1,
                                MatchedValue = m.Value
                            });

                            if (results.Count >= MaxRegexMatchesPerScript)
                                return results;
                        }
                    }
                    catch (RegexMatchTimeoutException) { }
                }
            }

            return results;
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

        private static string Sha256(string s)
        {
            using (SHA256 sha = System.Security.Cryptography.SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(s));
                return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
            }
        }

        private static int TryInt(object v, int fallback)
        {
            int n;
            return int.TryParse(v?.ToString(), out n) ? n : fallback;
        }

        private static string Truncate(string s, int max)
        {
            if (s == null) return "";
            return s.Length <= max ? s : s.Substring(0, max) + "...";
        }

        private class ScriptGroup
        {
            public string ScriptBlockId;
            public string Hostname;
            public string Path;
            public string UserId;
            public string ProcessId;
            public int MessageTotal;
            public SortedDictionary<int, string> Chunks = new SortedDictionary<int, string>();
            public DateTime? StartTime;
            public DateTime? EndTime;
        }

        private class ReconstructedScript
        {
            public string Hash;
            public string Text;
            public DateTime? FirstSeen;
            public string FirstHostname;
            public string FirstPath;
            public int ExecutionCount;
            public bool IsComplete;
        }

        private class ExecutionInfo
        {
            public string Hash;
            public string ScriptBlockId;
            public string Hostname;
            public string UserId;
            public DateTime? StartTime;
        }

        private class RegexRule
        {
            public string Category;
            public string Name;
            public Regex Compiled;
        }

        private class RegexMatch
        {
            public string Category;
            public string RuleName;
            public int LineNumber;
            public string MatchedValue;
        }

        private class ConsoleScriptDetail
        {
            public string Hash;
            public int ScriptLength;
            public int ExecutionCount;
            public string FirstPath;
            public string ScriptText;
            public List<string> Matches;
        }

        private class ScriptSummary
        {
            public string Hash;
            public string FirstPath;
            public int ExecutionCount;
            public int ScriptLength;
            public int MatchCount;
            public bool IsComplete;
        }
    }
}
