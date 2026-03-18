namespace SharpPrivHound.Models
{
    public class Finding
    {
        public string Check { get; set; }
        public string Severity { get; set; }
        public string Description { get; set; }
        public string AbuseInfo { get; set; }

        public Finding(string check, string severity, string description, string abuseInfo)
        {
            Check = check;
            Severity = severity;
            Description = description;
            AbuseInfo = abuseInfo;
        }
    }
}
