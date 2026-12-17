using System.Collections.Generic;
using Newtonsoft.Json;

namespace SharpPrivHound.Models
{
    public class Node
    {
        [JsonProperty("id")]
        public string Id { get; set; }

        [JsonProperty("kinds")]
        public string[] Kinds { get; set; }

        [JsonProperty("properties")]
        public Dictionary<string, object> Properties { get; set; }

        public Node(string id, string[] kinds)
        {
            Id = id;
            Kinds = kinds;
            Properties = new Dictionary<string, object>();
        }
    }
}
