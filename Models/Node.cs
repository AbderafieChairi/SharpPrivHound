using System.Collections.Generic;

namespace SharpPrivHound.Models
{
    public class Node
    {
        public string Id { get; set; }
        public string[] Kinds { get; set; }
        public Dictionary<string, object> Properties { get; set; }

        public Node(string id, string[] kinds)
        {
            Id = id;
            Kinds = kinds;
            Properties = new Dictionary<string, object>();
        }
    }
}
