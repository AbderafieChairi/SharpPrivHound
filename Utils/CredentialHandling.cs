using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace SharpPrivHound.Utils
{
    public static class CredentialHandling
    {
        private static readonly string[] SensitiveKeys =
        {
            "password", "password_xml", "secret", "credential", "credentials",
            "cpassword", "auth-data", "base64encodedticket", "sessionkey"
        };

        public static Dictionary<string, string> Redact(
            IDictionary<string, string> credential)
        {
            var result = new Dictionary<string, string>(
                StringComparer.OrdinalIgnoreCase);
            if (credential == null) return result;

            foreach (var entry in credential)
            {
                result[entry.Key] = IsSensitiveKey(entry.Key)
                    ? (string.IsNullOrEmpty(entry.Value) ? entry.Value : "[REDACTED]")
                    : entry.Value;
            }
            return result;
        }

        public static string Fingerprint(IDictionary<string, string> credential)
        {
            if (credential == null) return "credential|empty";

            string source = Get(credential, "source");
            string username = Get(credential, "username");
            string password = Get(credential, "password");
            string material = source + "|" + username + "|" + password;

            using (SHA256 sha = SHA256.Create())
            {
                byte[] bytes = sha.ComputeHash(Encoding.UTF8.GetBytes(material));
                return "credential|" + BitConverter.ToString(bytes).Replace("-", "").Substring(0, 32);
            }
        }

        public static bool IsSensitiveKey(string key)
        {
            if (string.IsNullOrWhiteSpace(key)) return false;
            foreach (string sensitive in SensitiveKeys)
            {
                if (key.Equals(sensitive, StringComparison.OrdinalIgnoreCase) ||
                    key.IndexOf(sensitive, StringComparison.OrdinalIgnoreCase) >= 0)
                    return true;
            }
            return false;
        }

        public static string Get(IDictionary<string, string> credential, string key)
        {
            if (credential == null) return null;
            if (credential.TryGetValue(key, out string value)) return value;

            foreach (var entry in credential)
            {
                if (entry.Key.Equals(key, StringComparison.OrdinalIgnoreCase))
                    return entry.Value;
            }
            return null;
        }

        public static void ClearSensitiveData(GraphBuilder graph)
        {
            if (graph == null) return;
            graph.ExtractedCreds.Clear();
            graph.ValidatedCreds.Clear();
        }
    }
}
