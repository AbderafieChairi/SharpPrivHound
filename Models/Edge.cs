using System.Collections.Generic;

namespace SharpPrivHound.Models
{
    public class Edge
    {
        public string StartId { get; set; }
        public string EndId { get; set; }
        public string Kind { get; set; }
        public Dictionary<string, object> Properties { get; set; }

        public Edge(string startId, string endId, string kind)
        {
            StartId = startId;
            EndId = endId;
            Kind = kind;
            Properties = new Dictionary<string, object>();
        }
    }
}
