using System;

namespace SharpPrivHound.Utils
{
    public static class CollectorConsole
    {
        public static void PrintSection(GraphBuilder graph, string moduleName)
        {
            Logger.ConsoleSection(moduleName);

            var findings = graph.GetCollectorFindings();
            int count = findings.Count;
            if (count == 0)
            {
                Logger.ConsoleResult("No findings.", false);
                return;
            }

            int shown = 0;
            foreach (var finding in findings)
            {
                if (shown >= 250) break;
                Console.ForegroundColor =
                    finding.Severity.Equals("CRITICAL", StringComparison.OrdinalIgnoreCase)
                        ? ConsoleColor.Red
                        : finding.Severity.Equals("HIGH", StringComparison.OrdinalIgnoreCase)
                            ? ConsoleColor.Yellow
                            : finding.Severity.Equals("MEDIUM", StringComparison.OrdinalIgnoreCase)
                                ? ConsoleColor.Cyan
                                : ConsoleColor.Gray;
                Console.WriteLine($"  [{finding.Severity}] {finding.Check}: {finding.Description}");
                Console.ResetColor();
                shown++;
            }
        }
    }
}
