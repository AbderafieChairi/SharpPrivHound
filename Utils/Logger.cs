using System;

namespace SharpPrivHound.Utils
{
    public static class Logger
    {
        public static void WriteBanner(string version, string hostname, string userDomain, string userName)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"\n  SharpPrivHound v{version} - Windows PrivEsc -> BloodHound OpenGraph");
            Console.WriteLine($"  Target: {hostname} | User: {userDomain}\\{userName}\n");
            Console.ResetColor();
        }

        public static void Status(string message, string type = "info")
        {
            ConsoleColor color = type == "info" ? ConsoleColor.Cyan :
                                  type == "finding" ? ConsoleColor.Green :
                                  type == "warn" ? ConsoleColor.Yellow :
                                  type == "error" ? ConsoleColor.Red : ConsoleColor.Cyan;

            Console.ForegroundColor = color;
            Console.WriteLine($"  [{type[0]}] {message}");
            Console.ResetColor();
        }

        public static void Summary(string message, ConsoleColor color)
        {
            Console.ForegroundColor = color;
            Console.WriteLine(message);
            Console.ResetColor();
        }
    }
}
