using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Threading.Tasks;

namespace SharpPrivHound.Utils
{
    public class BloodHoundClient
    {
        private readonly string _baseUrl;
        private readonly string _token;
        private readonly HttpClient _client;

        public BloodHoundClient(string baseUrl, string token)
        {
            _baseUrl = baseUrl.TrimEnd('/');
            _token = token;
            _client = new HttpClient();
            _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", _token);
            _client.DefaultRequestHeaders.Add("Prefer", "wait=30");
        }

        public async Task SyncSavedQueries(List<SharpPrivHound.Models.SavedQuery> localQueries)
        {
            Logger.Info($"Connecting to BloodHound at {_baseUrl} for query synchronization...");

            try
            {
                // 1. Get existing queries
                var existingQueries = await GetSavedQueries();
                Logger.Info($"Found {existingQueries.Count} existing saved queries.");

                // 2. Upload missing ones
                int uploadCount = 0;
                foreach (var q in localQueries)
                {
                    // Check if query exists by name or exact query string
                    bool exists = existingQueries.Any(ex => 
                        ex.Name.Trim().Equals(q.Name.Trim(), StringComparison.OrdinalIgnoreCase) || 
                        ex.Query.Trim() == q.Query.Trim());

                    if (!exists)
                    {
                        Logger.Info($"Uploading new query: {q.Name}");
                        await CreateSavedQuery(q);
                        uploadCount++;
                    }
                }

                if (uploadCount > 0)
                    Logger.Success($"Successfully uploaded {uploadCount} new queries!");
                else
                    Logger.Info("All queries are already synchronized.");
            }
            catch (Exception ex)
            {
                Logger.Error($"BloodHound API error (Queries): {ex.Message}");
            }
        }

        public async Task SyncCustomNodes(Dictionary<string, object> localNodes)
        {
            Logger.Info($"Connecting to BloodHound at {_baseUrl}...");

            try
            {
                // 1. Get existing custom nodes
                var existingNodes = await GetCustomNodes();
                var phNodes = existingNodes.Where(n => n.StartsWith("PH")).ToList();

                if (phNodes.Count > 0)
                {
                    Logger.Info($"Found {phNodes.Count} existing PH* custom nodes. Cleaning up...");
                    foreach (var node in phNodes)
                    {
                        await DeleteCustomNode(node);
                    }
                }

                // 2. Upload new nodes
                Logger.Info($"Uploading {localNodes.Count} custom node definitions...");
                await UploadCustomNodes(localNodes);
                Logger.Success("Custom nodes successfully synchronized!");
            }
            catch (Exception ex)
            {
                Logger.Error($"BloodHound API error: {ex.Message}");
            }
        }

        private async Task<List<string>> GetCustomNodes()
        {
            var response = await _client.GetAsync($"{_baseUrl}/api/v2/custom-nodes");
            response.EnsureSuccessStatusCode();

            string content = await response.Content.ReadAsStringAsync();
            Dictionary<string, object> json =
                SimpleJsonParser.AsObject(SimpleJsonParser.Parse(content));
            List<object> data = SimpleJsonParser.AsArray(
                SimpleJsonParser.Get(json, "data"));
            var nodes = new List<string>();
            if (data != null)
            {
                foreach (object item in data)
                {
                    Dictionary<string, object> node =
                        SimpleJsonParser.AsObject(item);
                    if (node == null) continue;
                    string kindName = SimpleJsonParser.AsString(
                        SimpleJsonParser.Get(node, "kindName"));
                    if (!string.IsNullOrEmpty(kindName)) nodes.Add(kindName);
                }
            }
            return nodes;
        }

        private async Task DeleteCustomNode(string kindName)
        {
            var response = await _client.DeleteAsync($"{_baseUrl}/api/v2/custom-nodes/{kindName}");
            if (!response.IsSuccessStatusCode)
            {
                Logger.Warn($"Failed to delete custom node {kindName}: {response.StatusCode}");
            }
        }

        private async Task UploadCustomNodes(Dictionary<string, object> localNodes)
        {
            var payload = new Dictionary<string, object>
            {
                { "custom_types", localNodes }
            };
            string json = SimpleJsonParser.Serialize(payload);
            var content = new StringContent(json, Encoding.UTF8, "application/json");

            var response = await _client.PostAsync($"{_baseUrl}/api/v2/custom-nodes", content);
            response.EnsureSuccessStatusCode();
        }

        private async Task<List<SharpPrivHound.Models.SavedQuery>> GetSavedQueries()
        {
            var response = await _client.GetAsync($"{_baseUrl}/api/v2/saved-queries?skip=0&limit=10000&scope=all");
            response.EnsureSuccessStatusCode();

            string content = await response.Content.ReadAsStringAsync();
            Dictionary<string, object> json =
                SimpleJsonParser.AsObject(SimpleJsonParser.Parse(content));
            List<object> data = SimpleJsonParser.AsArray(
                SimpleJsonParser.Get(json, "data"));
            var queries = new List<SharpPrivHound.Models.SavedQuery>();
            if (data != null)
            {
                foreach (object item in data)
                {
                    Dictionary<string, object> map =
                        SimpleJsonParser.AsObject(item);
                    if (map == null) continue;
                    queries.Add(new SharpPrivHound.Models.SavedQuery
                    {
                        Name = SimpleJsonParser.AsString(
                            SimpleJsonParser.Get(map, "name")),
                        Query = SimpleJsonParser.AsString(
                            SimpleJsonParser.Get(map, "query")),
                        Description = SimpleJsonParser.AsString(
                            SimpleJsonParser.Get(map, "description"))
                    });
                }
            }
            return queries;
        }

        private async Task CreateSavedQuery(SharpPrivHound.Models.SavedQuery query)
        {
            var payload = new Dictionary<string, object>
            {
                { "name", query.Name },
                { "query", query.Query },
                { "description", query.Description }
            };
            string json = SimpleJsonParser.Serialize(payload);
            var content = new StringContent(json, Encoding.UTF8, "application/json");

            var response = await _client.PostAsync($"{_baseUrl}/api/v2/saved-queries", content);
            if (!response.IsSuccessStatusCode)
            {
                string error = await response.Content.ReadAsStringAsync();
                throw new Exception($"Failed to create query '{query.Name}': {response.StatusCode} - {error}");
            }
        }
    }
}
