using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace SharpPrivHound.Utils
{
    public static class SimpleJsonParser
    {
        public static object Parse(string json)
        {
            if (json == null) throw new ArgumentNullException("json");
            var parser = new Parser(json);
            object value = parser.ParseValue();
            parser.SkipWhitespace();
            if (!parser.End)
                throw new FormatException("Unexpected trailing JSON content.");
            return value;
        }

        public static Dictionary<string, object> AsObject(object value)
        {
            return value as Dictionary<string, object>;
        }

        public static List<object> AsArray(object value)
        {
            return value as List<object>;
        }

        public static string AsString(object value)
        {
            return value as string;
        }

        public static bool AsBool(object value)
        {
            return value is bool && (bool)value;
        }

        public static int AsInt(object value)
        {
            if (value is int integer) return integer;
            if (value is long longValue) return checked((int)longValue);
            if (value is double doubleValue) return checked((int)doubleValue);
            if (value is string text && int.TryParse(text, NumberStyles.Integer,
                CultureInfo.InvariantCulture, out integer)) return integer;
            return 0;
        }

        public static object Get(object value, string key)
        {
            Dictionary<string, object> map = AsObject(value);
            if (map == null) return null;
            object result;
            return map.TryGetValue(key, out result) ? result : null;
        }

        public static string SerializeIndented(object value)
        {
            var sb = new StringBuilder();
            WriteValue(sb, value, 0, true);
            return sb.ToString();
        }

        public static string Serialize(object value)
        {
            var sb = new StringBuilder();
            WriteValue(sb, value, 0, false);
            return sb.ToString();
        }

        private static void WriteValue(StringBuilder sb, object value, int indent,
            bool indented)
        {
            if (value == null) sb.Append("null");
            else if (value is string text) WriteString(sb, text);
            else if (value is bool boolean) sb.Append(boolean ? "true" : "false");
            else if (value is char character) WriteString(sb, character.ToString());
            else if (value is Dictionary<string, object> map)
                WriteObject(sb, map, indent, indented);
            else if (value is System.Collections.IDictionary dictionary)
                WriteDictionary(sb, dictionary, indent, indented);
            else if (value is System.Collections.IEnumerable enumerable &&
                     !(value is string))
                WriteEnumerable(sb, enumerable, indent, indented);
            else if (value is double doubleValue)
                sb.Append(doubleValue.ToString("R", CultureInfo.InvariantCulture));
            else if (value is float floatValue)
                sb.Append(floatValue.ToString("R", CultureInfo.InvariantCulture));
            else if (value.GetType().IsClass)
            {
                var objectMap = new Dictionary<string, object>(StringComparer.Ordinal);
                foreach (var property in value.GetType().GetProperties(
                    System.Reflection.BindingFlags.Public |
                    System.Reflection.BindingFlags.Instance))
                {
                    if (property.GetIndexParameters().Length == 0)
                        objectMap[property.Name] = property.GetValue(value, null);
                }
                WriteObject(sb, objectMap, indent, indented);
            }
            else
                sb.Append(Convert.ToString(value, CultureInfo.InvariantCulture));
        }

        private static void WriteObject(StringBuilder sb,
            Dictionary<string, object> map, int indent, bool indented)
        {
            sb.Append("{");
            if (map.Count == 0) { sb.Append("}"); return; }
            if (indented) sb.AppendLine();
            int index = 0;
            foreach (KeyValuePair<string, object> pair in map)
            {
                if (indented) sb.Append(' ', (indent + 2) * 2);
                WriteString(sb, pair.Key);
                sb.Append(indented ? ": " : ":");
                WriteValue(sb, pair.Value, indent + 1, indented);
                if (++index < map.Count) sb.Append(indented ? "," + Environment.NewLine : ",");
            }
            if (indented) { sb.AppendLine(); sb.Append(' ', indent * 2); }
            sb.Append("}");
        }

        private static void WriteDictionary(StringBuilder sb,
            System.Collections.IDictionary dictionary, int indent, bool indented)
        {
            sb.Append("{");
            if (dictionary.Count == 0) { sb.Append("}"); return; }
            if (indented) sb.AppendLine();
            int index = 0;
            foreach (System.Collections.DictionaryEntry pair in dictionary)
            {
                if (indented) sb.Append(' ', (indent + 2) * 2);
                WriteString(sb, Convert.ToString(pair.Key, CultureInfo.InvariantCulture));
                sb.Append(indented ? ": " : ":");
                WriteValue(sb, pair.Value, indent + 1, indented);
                if (++index < dictionary.Count)
                    sb.Append(indented ? "," + Environment.NewLine : ",");
            }
            if (indented) { sb.AppendLine(); sb.Append(' ', indent * 2); }
            sb.Append("}");
        }

        private static void WriteEnumerable(StringBuilder sb,
            System.Collections.IEnumerable enumerable, int indent, bool indented)
        {
            sb.Append("[");
            var items = new List<object>();
            foreach (object item in enumerable) items.Add(item);
            if (items.Count == 0) { sb.Append("]"); return; }
            if (indented) sb.AppendLine();
            for (int i = 0; i < items.Count; i++)
            {
                if (indented) sb.Append(' ', (indent + 2) * 2);
                WriteValue(sb, items[i], indent + 1, indented);
                if (i + 1 < items.Count)
                    sb.Append(indented ? "," + Environment.NewLine : ",");
            }
            if (indented) { sb.AppendLine(); sb.Append(' ', indent * 2); }
            sb.Append("]");
        }

        private static void WriteString(StringBuilder sb, string value)
        {
            sb.Append('"');
            foreach (char c in value ?? "")
            {
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < ' ')
                            sb.Append("\\u" + ((int)c).ToString("x4"));
                        else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
        }

        private sealed class Parser
        {
            private readonly string _json;
            private int _index;
            public bool End { get { return _index >= _json.Length; } }

            public Parser(string json) { _json = json; }

            public void SkipWhitespace()
            {
                while (!End && char.IsWhiteSpace(_json[_index])) _index++;
            }

            public object ParseValue()
            {
                SkipWhitespace();
                if (End) throw new FormatException("Unexpected end of JSON.");
                char c = _json[_index];
                if (c == '{') return ParseObject();
                if (c == '[') return ParseArray();
                if (c == '"') return ParseString();
                if (c == '-' || char.IsDigit(c)) return ParseNumber();
                if (Match("true")) return true;
                if (Match("false")) return false;
                if (Match("null")) return null;
                throw new FormatException("Invalid JSON value at position " + _index);
            }

            private Dictionary<string, object> ParseObject()
            {
                var map = new Dictionary<string, object>(StringComparer.Ordinal);
                _index++;
                SkipWhitespace();
                if (_index < _json.Length && _json[_index] == '}') { _index++; return map; }
                while (true)
                {
                    SkipWhitespace();
                    if (End || _json[_index] != '"')
                        throw new FormatException("Expected JSON object key.");
                    string key = (string)ParseString();
                    SkipWhitespace();
                    if (End || _json[_index++] != ':')
                        throw new FormatException("Expected ':' after JSON key.");
                    object value = ParseValue();
                    map[key] = value;
                    SkipWhitespace();
                    if (End) throw new FormatException("Unterminated JSON object.");
                    char c = _json[_index++];
                    if (c == '}') break;
                    if (c != ',') throw new FormatException("Expected ',' or '}' in JSON object.");
                }
                return map;
            }

            private List<object> ParseArray()
            {
                var list = new List<object>();
                _index++;
                SkipWhitespace();
                if (_index < _json.Length && _json[_index] == ']') { _index++; return list; }
                while (true)
                {
                    list.Add(ParseValue());
                    SkipWhitespace();
                    if (End) throw new FormatException("Unterminated JSON array.");
                    char c = _json[_index++];
                    if (c == ']') break;
                    if (c != ',') throw new FormatException("Expected ',' or ']' in JSON array.");
                }
                return list;
            }

            private object ParseString()
            {
                _index++;
                var sb = new StringBuilder();
                while (!End)
                {
                    char c = _json[_index++];
                    if (c == '"') return sb.ToString();
                    if (c != '\\') { sb.Append(c); continue; }
                    if (End) throw new FormatException("Unterminated JSON escape.");
                    char escaped = _json[_index++];
                    switch (escaped)
                    {
                        case '"': sb.Append('"'); break;
                        case '\\': sb.Append('\\'); break;
                        case '/': sb.Append('/'); break;
                        case 'b': sb.Append('\b'); break;
                        case 'f': sb.Append('\f'); break;
                        case 'n': sb.Append('\n'); break;
                        case 'r': sb.Append('\r'); break;
                        case 't': sb.Append('\t'); break;
                        case 'u':
                            if (_index + 4 > _json.Length)
                                throw new FormatException("Invalid JSON Unicode escape.");
                            string hex = _json.Substring(_index, 4);
                            ushort code;
                            if (!ushort.TryParse(hex, NumberStyles.HexNumber,
                                CultureInfo.InvariantCulture, out code))
                                throw new FormatException("Invalid JSON Unicode escape.");
                            sb.Append((char)code);
                            _index += 4;
                            break;
                        default: throw new FormatException("Invalid JSON escape.");
                    }
                }
                throw new FormatException("Unterminated JSON string.");
            }

            private object ParseNumber()
            {
                int start = _index;
                if (_json[_index] == '-') _index++;
                while (!End && char.IsDigit(_json[_index])) _index++;
                bool floating = false;
                if (!End && _json[_index] == '.') {
                    floating = true; _index++;
                    while (!End && char.IsDigit(_json[_index])) _index++;
                }
                if (!End && (_json[_index] == 'e' || _json[_index] == 'E')) {
                    floating = true; _index++;
                    if (!End && (_json[_index] == '+' || _json[_index] == '-')) _index++;
                    while (!End && char.IsDigit(_json[_index])) _index++;
                }
                string text = _json.Substring(start, _index - start);
                if (floating) {
                    double doubleValue;
                    if (double.TryParse(text, NumberStyles.Float,
                        CultureInfo.InvariantCulture, out doubleValue))
                        return doubleValue;
                } else {
                    long longValue;
                    if (long.TryParse(text, NumberStyles.Integer,
                        CultureInfo.InvariantCulture, out longValue))
                        return longValue;
                }
                throw new FormatException("Invalid JSON number.");
            }

            private bool Match(string text)
            {
                if (_index + text.Length > _json.Length) return false;
                if (string.Compare(_json, _index, text, 0, text.Length,
                    StringComparison.Ordinal) != 0) return false;
                _index += text.Length;
                return true;
            }
        }
    }
}
