using System;
using System.Collections;
using System.Collections.Generic;

namespace SharpPrivHound.Utils
{
    public sealed class SimpleYamlParser
    {
        private readonly List<string> _lines;
        private int _index;

        private SimpleYamlParser(string yaml)
        {
            _lines = new List<string>();
            foreach (string line in (yaml ?? "").Replace("\r\n", "\n").Replace('\r', '\n').Split('\n'))
            {
                string trimmed = line.Trim();
                if (trimmed.Length == 0 || trimmed.StartsWith("#", StringComparison.Ordinal))
                    continue;
                _lines.Add(line);
            }
        }

        public static object Parse(string yaml)
        {
            var parser = new SimpleYamlParser(yaml);
            if (parser._lines.Count == 0) return null;
            return parser.ParseNode(ref parser._index, parser.GetIndent(parser._lines[0]));
        }

        public static Dictionary<string, object> AsMap(object value)
        {
            return value as Dictionary<string, object>;
        }

        public static List<object> AsList(object value)
        {
            return value as List<object>;
        }

        public static string AsString(object value)
        {
            return value as string;
        }

        public static bool AsBool(object value)
        {
            return value is bool boolean && boolean;
        }

        public static object GetValue(IDictionary<string, object> map, string key)
        {
            object value;
            return map != null && map.TryGetValue(key, out value) ? value : null;
        }

        private object ParseNode(ref int index, int indent)
        {
            if (index >= _lines.Count) return null;
            int nextIndent = GetIndent(_lines[index]);
            if (nextIndent < indent) return null;
            return GetContent(_lines[index]).StartsWith("- ", StringComparison.Ordinal)
                ? ParseSequence(ref index, indent)
                : (object)ParseMapping(ref index, indent);
        }

        private Dictionary<string, object> ParseMapping(ref int index, int indent)
        {
            var map = new Dictionary<string, object>(StringComparer.Ordinal);
            while (index < _lines.Count)
            {
                string line = _lines[index];
                int lineIndent = GetIndent(line);
                string content = GetContent(line);
                if (lineIndent < indent || content.StartsWith("- ", StringComparison.Ordinal))
                    break;
                if (lineIndent > indent)
                    break;

                int colon = FindKeySeparator(content);
                if (colon < 0)
                    throw new FormatException($"Invalid YAML mapping near line {_index + 1}.");
                string key = content.Substring(0, colon).Trim();
                string rest = content.Substring(colon + 1).Trim();
                index++;

                if (rest.Length == 0)
                {
                    if (index < _lines.Count &&
                        (GetIndent(_lines[index]) > indent ||
                         GetContent(_lines[index]).StartsWith("- ", StringComparison.Ordinal)))
                        map[key] = ParseNode(ref index, GetIndent(_lines[index]));
                    else
                        map[key] = null;
                }
                else
                {
                    map[key] = ParseScalar(ref index, rest);
                }
            }
            return map;
        }

        private List<object> ParseSequence(ref int index, int indent)
        {
            var list = new List<object>();
            while (index < _lines.Count)
            {
                int lineIndent = GetIndent(_lines[index]);
                string content = GetContent(_lines[index]);
                if (lineIndent < indent)
                    break;
                if (lineIndent == indent && !content.StartsWith("- ", StringComparison.Ordinal))
                    break;
                if (lineIndent != indent)
                    break;

                string item = content.Substring(1).Trim();
                index++;
                if (item.Length == 0)
                {
                    if (index < _lines.Count && GetIndent(_lines[index]) > indent)
                        list.Add(ParseNode(ref index, GetIndent(_lines[index])));
                    else
                        list.Add(null);
                    continue;
                }

                int colon = FindKeySeparator(item);
                if (colon < 0)
                {
                    list.Add(ParseScalar(item));
                    continue;
                }

                string key = item.Substring(0, colon).Trim();
                string rest = item.Substring(colon + 1).Trim();
                var map = new Dictionary<string, object>(StringComparer.Ordinal);
                if (rest.Length == 0)
                {
                    if (index < _lines.Count && GetIndent(_lines[index]) > indent)
                        map[key] = ParseNode(ref index, GetIndent(_lines[index]));
                    else
                        map[key] = null;
                }
                else
                {
                    map[key] = ParseScalar(ref index, rest);
                }

                if (index < _lines.Count)
                {
                    int continuationIndent = GetIndent(_lines[index]);
                    if (continuationIndent > indent &&
                        !GetContent(_lines[index]).StartsWith("- ", StringComparison.Ordinal))
                    {
                        Dictionary<string, object> continuation =
                            ParseMapping(ref index, continuationIndent);
                        foreach (KeyValuePair<string, object> pair in continuation)
                            map[pair.Key] = pair.Value;
                    }
                }
                list.Add(map);
            }
            return list;
        }

        private static object ParseScalar(string value)
        {
            value = value.Trim();
            if (value.Length == 0) return "";
            if (value.Equals("true", StringComparison.OrdinalIgnoreCase)) return true;
            if (value.Equals("false", StringComparison.OrdinalIgnoreCase)) return false;
            if (value.Equals("null", StringComparison.OrdinalIgnoreCase) ||
                value.Equals("~", StringComparison.Ordinal)) return null;
            if (value == "[]") return new List<object>();

            if (value.Length >= 2 && value.StartsWith("[", StringComparison.Ordinal) &&
                value.EndsWith("]", StringComparison.Ordinal))
            {
                var list = new List<object>();
                foreach (string item in SplitInlineList(value.Substring(1, value.Length - 2)))
                    list.Add(ParseScalar(item));
                return list;
            }

            if (value[0] == '\'')
            {
                if (value.Length >= 2 && value[value.Length - 1] == '\'')
                    return value.Substring(1, value.Length - 2).Replace("''", "'");
            }
            if (value[0] == '"')
            {
                if (value.Length >= 2 && value[value.Length - 1] == '"')
                    return value.Substring(1, value.Length - 2);
            }
            return value;
        }

        private object ParseScalar(ref int index, string value)
        {
            value = value.Trim();
            if (value.Length == 0) return "";
            if ((value[0] == '\'' || value[0] == '"') &&
                !HasClosingQuote(value, value[0]))
            {
                char quote = value[0];
                string combined = value;
                while (index < _lines.Count)
                {
                    string continuation = GetContent(_lines[index]).Trim();
                    index++;
                    combined += "\n" + continuation;
                    if (HasClosingQuote(combined, quote))
                        break;
                }
                value = combined;
            }
            if (value.Equals("true", StringComparison.OrdinalIgnoreCase)) return true;
            if (value.Equals("false", StringComparison.OrdinalIgnoreCase)) return false;
            if (value.Equals("null", StringComparison.OrdinalIgnoreCase) ||
                value.Equals("~", StringComparison.Ordinal)) return null;
            if (value == "[]") return new List<object>();

            if (value.Length >= 2 && value.StartsWith("[", StringComparison.Ordinal) &&
                value.EndsWith("]", StringComparison.Ordinal))
            {
                var list = new List<object>();
                foreach (string item in SplitInlineList(value.Substring(1, value.Length - 2)))
                    list.Add(ParseScalar(item));
                return list;
            }

            if (value[0] == '\'')
            {
                if (value.Length >= 2 && value[value.Length - 1] == '\'')
                    return value.Substring(1, value.Length - 2).Replace("''", "'");
            }
            if (value[0] == '"')
            {
                if (value.Length >= 2 && value[value.Length - 1] == '"')
                    return value.Substring(1, value.Length - 2);
            }
            return value;
        }

        private static bool HasClosingQuote(string value, char quote)
        {
            if (value.Length < 2 || value[0] != quote) return false;
            if (quote == '\'')
            {
                for (int i = 1; i < value.Length; i++)
                {
                    if (value[i] != '\'') continue;
                    if (i + 1 < value.Length && value[i + 1] == '\'')
                    {
                        i++;
                        continue;
                    }
                    return i == value.Length - 1;
                }
                return false;
            }
            for (int i = 1; i < value.Length; i++)
            {
                if (value[i] == '"' && (i == 0 || value[i - 1] != '\\'))
                    return i == value.Length - 1;
            }
            return false;
        }

        private static IEnumerable<string> SplitInlineList(string value)
        {
            var items = new List<string>();
            int start = 0;
            char quote = '\0';
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if (c == '\'' || c == '"')
                {
                    if (quote == '\0') quote = c;
                    else if (quote == c) quote = '\0';
                }
                else if (c == ',' && quote == '\0')
                {
                    items.Add(value.Substring(start, i - start).Trim());
                    start = i + 1;
                }
            }
            if (start < value.Length)
                items.Add(value.Substring(start).Trim());
            return items;
        }

        private static int FindKeySeparator(string content)
        {
            char quote = '\0';
            for (int i = 0; i < content.Length; i++)
            {
                char c = content[i];
                if (c == '\'' || c == '"')
                {
                    if (quote == '\0') quote = c;
                    else if (quote == c) quote = '\0';
                }
                else if (c == ':' && quote == '\0')
                    return i;
            }
            return -1;
        }

        private int GetIndent(string line)
        {
            int indent = 0;
            while (indent < line.Length)
            {
                if (line[indent] == ' ') indent++;
                else if (line[indent] == '\t') indent += 2;
                else break;
            }
            return indent;
        }

        private static string GetContent(string line)
        {
            int start = 0;
            while (start < line.Length &&
                (line[start] == ' ' || line[start] == '\t'))
                start++;
            return line.Substring(start);
        }
    }
}
