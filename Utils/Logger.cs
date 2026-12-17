using System;
using System.IO;
using System.Security;
using System.ComponentModel;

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

        public static void Info(string message) => Status(message, "info");
        public static void Success(string message) => Status(message, "finding");
        public static void Warn(string message) => Status(message, "warn");
        public static void Error(string message) => Status(message, "error");

        public static void Summary(string message, ConsoleColor color)
        {
            Console.ForegroundColor = color;
            Console.WriteLine(message);
            Console.ResetColor();
        }

        public static void ConsoleSection(string moduleName)
        {
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine();
            Console.WriteLine($"========== {moduleName.ToUpperInvariant()} ==========");
            Console.ResetColor();
        }

        public static void ConsoleResult(string message, bool finding = false)
        {
            Console.ForegroundColor = finding ? ConsoleColor.Green : ConsoleColor.Gray;
            Console.WriteLine(finding ? $"  [+] {message}" : $"  [-] {message}");
            Console.ResetColor();
        }

        public static void CollectorDiagnostic(string collector, string operation,
            Exception exception, string path = null)
        {
            string code = ClassifyException(exception);
            string severity = code == "ACCESS_DENIED" ? "WARN" : "ERROR";
            string detail = $"{collector}: {operation} failed [{code}]";
            if (!string.IsNullOrEmpty(path))
                detail += $" at {path}";
            detail += $" ({exception.GetType().Name}: {SafeExceptionMessage(exception)})";
            Status(detail, severity == "WARN" ? "warn" : "error");
        }

        public static string ClassifyException(Exception exception)
        {
            if (exception is UnauthorizedAccessException ||
                exception is SecurityException)
                return "ACCESS_DENIED";
            if (exception is IOException ||
                exception is DirectoryNotFoundException ||
                exception is FileNotFoundException)
            {
                if (exception is IOException io &&
                    io.HResult == unchecked((int)0x80070005))
                    return "ACCESS_DENIED";
                return "RESOURCE_NOT_FOUND";
            }
            if (exception is NotSupportedException ||
                exception is PlatformNotSupportedException ||
                exception is DllNotFoundException ||
                exception is EntryPointNotFoundException)
                return "FEATURE_UNAVAILABLE";
            if (exception is TimeoutException)
                return "TIMEOUT";
            if (exception is ArgumentException)
                return "INVALID_ARGUMENT";
            return "UNEXPECTED_ERROR";
        }

        public static string SafeExceptionMessage(Exception exception)
        {
            if (exception == null) return "Unknown error";
            string message = exception.Message?.Trim();
            if (string.IsNullOrEmpty(message)) return exception.GetType().Name;
            return message.Replace('\r', ' ').Replace('\n', ' ');
        }
    }
}
