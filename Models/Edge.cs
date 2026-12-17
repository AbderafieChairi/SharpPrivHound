using System.Collections.Generic;
using Newtonsoft.Json;

namespace SharpPrivHound.Models
{
    public class EdgeEndpoint
    {
        [JsonProperty("value")]
        public string Value { get; set; }

        [JsonProperty("match_by")]
        public string MatchBy { get; set; } = "id";

        public EdgeEndpoint(string value)
        {
            Value = value;
        }
    }

    public class Edge
    {
        [JsonProperty("start")]
        public EdgeEndpoint Start { get; set; }

        [JsonProperty("end")]
        public EdgeEndpoint End { get; set; }

        [JsonProperty("kind")]
        public string Kind { get; set; }

        [JsonProperty("properties")]
        public Dictionary<string, object> Properties { get; set; }

        public Edge(string startId, string endId, string kind)
        {
            Start = new EdgeEndpoint(startId);
            End = new EdgeEndpoint(endId);
            Kind = kind;
            Properties = new Dictionary<string, object>();
        }
    }
}
