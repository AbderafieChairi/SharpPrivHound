using System.Collections.Generic;

namespace SharpPrivHound.Models
{
    public class EdgeEndpoint
    {
        public string Value { get; set; }
        public string MatchBy { get; set; } = "id";

        public EdgeEndpoint(string value)
        {
            Value = value;
        }
    }

    public class Edge
    {
        public EdgeEndpoint Start { get; set; }
        public EdgeEndpoint End { get; set; }
        public string Kind { get; set; }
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
