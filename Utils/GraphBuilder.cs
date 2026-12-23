using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Linq;
using SharpPrivHound.Models;

namespace SharpPrivHound.Utils
{
    public class GraphBuilder
    {
        public string Hostname { get; }
        public List<Node> Nodes { get; } = new();
        public List<Edge> Edges { get; } = new();
        public List<Finding> Findings { get; } = new();

        private HashSet<string> _nodeIds = new();
        private HashSet<string> _edgeIds = new();
        private int _collectorFindingStart;

        public List<Dictionary<string, string>> ExtractedCreds { get; } = new();
        public List<Dictionary<string, string>> ValidatedCreds { get; } = new();
        public List<Diagnostic> Diagnostics { get; } = new();
        private readonly HashSet<string> _extractedCredentialIds = new(StringComparer.Ordinal);
        private readonly HashSet<string> _validatedCredentialIds = new(StringComparer.Ordinal);

        public void AddExtractedCredential(Dictionary<string, string> credential)
        {
            if (credential == null) return;
            string fingerprint = CredentialHandling.Fingerprint(credential);
            if (_extractedCredentialIds.Add(fingerprint))
                ExtractedCreds.Add(credential);
        }

        public void AddValidatedCredential(Dictionary<string, string> credential)
        {
            if (credential == null) return;
            string fingerprint = CredentialHandling.Fingerprint(credential);
            if (_validatedCredentialIds.Add(fingerprint))
                ValidatedCreds.Add(credential);
        }

        public IReadOnlyList<Dictionary<string, string>> GetExtractedCredentials(
            bool includeSecrets)
        {
            if (includeSecrets) return ExtractedCreds;

            var redacted = new List<Dictionary<string, string>>();
            foreach (var credential in ExtractedCreds)
                redacted.Add(CredentialHandling.Redact(credential));
            return redacted;
        }

        public IReadOnlyList<Dictionary<string, string>> GetValidatedCredentials(
            bool includeSecrets)
        {
            if (includeSecrets) return ValidatedCreds;

            var redacted = new List<Dictionary<string, string>>();
            foreach (var credential in ValidatedCreds)
                redacted.Add(CredentialHandling.Redact(credential));
            return redacted;
        }

        public void AddDiagnostic(string collector, string operation, string code,
            string severity, string message, string path = null,
            Exception exception = null)
        {
            Diagnostics.Add(new Diagnostic
            {
                Collector = string.IsNullOrWhiteSpace(collector) ? "Unknown" : collector,
                Operation = string.IsNullOrWhiteSpace(operation) ? "Unknown" : operation,
                Code = string.IsNullOrWhiteSpace(code) ? "UNEXPECTED_ERROR" : code,
                Severity = string.IsNullOrWhiteSpace(severity) ? "ERROR" : severity.ToUpperInvariant(),
                Message = message ?? "No diagnostic message provided",
                Path = path,
                ExceptionType = exception?.GetType().FullName
            });
        }

        public void BeginCollector()
        {
            _collectorFindingStart = Findings.Count;
        }

        public IReadOnlyList<Models.Finding> GetCollectorFindings()
        {
            var result = new List<Models.Finding>();
            for (int i = _collectorFindingStart; i < Findings.Count; i++)
                result.Add(Findings[i]);
            return result;
        }

        public GraphBuilder(string hostname)
        {
            Hostname = hostname.ToUpper();
        }

        public string NewId(string type, string name)
        {
            using (SHA256 sha256 = SHA256.Create())
            {
                byte[] bytes = Encoding.UTF8.GetBytes($"{Hostname}|{type}|{name}");
                byte[] hash = sha256.ComputeHash(bytes);
                string hex = BitConverter.ToString(hash).Replace("-", "");
                return hex.Substring(0, 32).ToUpper();
            }
        }

        /// <summary>
        /// Convenience overload: derives the node id from (idType, idName) via
        /// <see cref="NewId"/>, injects the standard "name" and "hostname"
        /// properties, then delegates to the low-level overload. This centralizes
        /// the node-naming convention so collectors no longer hand-build the id,
        /// the "name" entry and the "hostname" entry at every call site.
        /// Pass <paramref name="displayName"/> when the display name differs from
        /// the id-name (e.g. a decorated or upper-cased label); otherwise idName
        /// is used. Set <paramref name="includeHostname"/> to false for the few
        /// node kinds that deliberately carry no "hostname" property (or supply
        /// their own); when true the current host is injected.
        /// </summary>
        public string AddNode(string idType, string idName, string[] kinds,
            Dictionary<string, object> properties, string displayName = null,
            bool includeHostname = true)
        {
            properties ??= new Dictionary<string, object>();
            properties["name"] = displayName ?? idName;
            if (includeHostname)
                properties["hostname"] = Hostname;
            return AddNode(NewId(idType, idName), kinds, properties);
        }

        public string AddNode(string id, string[] kinds, Dictionary<string, object> properties)
        {
            if (_nodeIds.Contains(id)) return id;

            _nodeIds.Add(id);

            if (properties.ContainsKey("name") && properties["name"] is string nameProps)
            {
                properties["name"] = nameProps.ToUpper();
            }
            properties["objectid"] = id;

            // Remove nulls
            var keysToRemove = new List<string>();
            foreach (var kvp in properties)
            {
                if (kvp.Value == null) keysToRemove.Add(kvp.Key);
            }
            foreach (var k in keysToRemove) properties.Remove(k);

            // Pass all kinds to match original script behavior
            Nodes.Add(new Node(id, kinds) { Properties = properties });
            return id;
        }

        public void AddEdge(string startId, string endId, string kind, Dictionary<string, object>? properties = null)
        {
            string edgeKey = $"{startId}|{endId}|{kind}";
            if (_edgeIds.Contains(edgeKey)) return;

            _edgeIds.Add(edgeKey);

            properties ??= new Dictionary<string, object>();

            // Remove nulls
            var keysToRemove = new List<string>();
            foreach (var kvp in properties)
            {
                if (kvp.Value == null) keysToRemove.Add(kvp.Key);
            }
            foreach (var k in keysToRemove) properties.Remove(k);

            var edge = new Edge(startId, endId, kind) { Properties = properties };
            Edges.Add(edge);
        }

        public void AddFinding(string check, string severity, string description, string abuseInfo)
        {
            Findings.Add(new Finding(check, severity, description, abuseInfo));
        }
    }
}
