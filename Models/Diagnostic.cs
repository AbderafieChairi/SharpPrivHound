
namespace SharpPrivHound.Models
{
    public class Diagnostic
    {
        public string Collector { get; set; }
        public string Operation { get; set; }
        public string Code { get; set; }
        public string Severity { get; set; }
        public string Message { get; set; }
        public string Path { get; set; }
        public string ExceptionType { get; set; }
    }
}
