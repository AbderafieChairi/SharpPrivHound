using Newtonsoft.Json;

namespace SharpPrivHound.Models
{
    public class SavedQuery
    {
        [JsonProperty("name")]
        public string Name { get; set; }

        [JsonProperty("query")]
        public string Query { get; set; }

        [JsonProperty("description")]
        public string Description { get; set; }
    }
}
