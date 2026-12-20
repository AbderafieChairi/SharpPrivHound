using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    public class AppCmdSecurityCollector : ICollector
    {
        public string Name => "AppCmdAndSecurityPackages";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);

        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityPackageInfo
        {
            public uint Flags;
            public ushort Version;
            public ushort RpcId;
            public uint MaxToken;
            public IntPtr Name;
            public IntPtr Comment;
        }

        [DllImport("secur32.dll", EntryPoint = "EnumerateSecurityPackagesW",
            SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int EnumerateSecurityPackages(
            out uint packageCount, out IntPtr packageArray);

        [DllImport("secur32.dll", SetLastError = true)]
        private static extern int FreeContextBuffer(IntPtr contextBuffer);

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Checking AppCmd/IIS and security packages...", "info");
            int count = 0;
            count += CheckAppCmd(graph);
            count += CheckSecurityPackages(graph);

            Logger.Status($"Found {count} AppCmd/security-package item(s)",
                count > 0 ? "finding" : "info");
        }

        private int CheckAppCmd(GraphBuilder graph)
        {
            int count = 0;
            string systemRoot = Environment.GetEnvironmentVariable("SystemRoot");
            if (string.IsNullOrEmpty(systemRoot)) return 0;

            string appCmd = Path.Combine(systemRoot, @"System32\inetsrv\appcmd.exe");
            if (!File.Exists(appCmd)) return 0;

            string currentUserId = graph.NewId("user", Environment.UserName);
            string appCmdNode = graph.NewId("appcmd", appCmd);
            graph.AddNode(appCmdNode, new[] { "PHIISCredentialSource" },
                new Dictionary<string, object>
                {
                    { "name", $"APPCMD:{appCmd}@{graph.Hostname}" },
                    { "file_path", appCmd },
                    { "hostname", graph.Hostname }
                });
            graph.AddEdge(currentUserId, appCmdNode, "PHCanInspectIISCredentials",
                new Dictionary<string, object>
                {
                    { "mitre", "T1552.001" }
                });
            graph.AddFinding("AppCmd", "MEDIUM",
                $"IIS AppCmd executable found: {appCmd}",
                "Run authorized application-pool and virtual-directory credential recovery.");
            count++;

            bool isAdmin = false;
            try
            {
                using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                {
                    isAdmin = new WindowsPrincipal(identity).IsInRole(
                        WindowsBuiltInRole.Administrator);
                }
            }
            catch { }
            if (!isAdmin) return count;

            string script =
                "$ErrorActionPreference='SilentlyContinue';" +
                "$a='" + appCmd.Replace("'", "''") + "';" +
                "$rows=@();" +
                "$pools=@(& $a list apppools /text:name);" +
                "foreach($pool in $pools){$user=& $a list apppool $pool /text:processmodel.username;" +
                "$pass=& $a list apppool $pool /text:processmodel.password;" +
                "if($pass){$rows+=[pscustomobject]@{user=$user;pass=$pass;type='ApplicationPool';" +
                "vdir='';apppool=$pool}}}" +
                "$vdirs=@(& $a list vdir /text:vdir.name);" +
                "foreach($vdir in $vdirs){$user=& $a list vdir $vdir /text:userName;" +
                "$pass=& $a list vdir $vdir /text:password;" +
                "if($pass){$rows+=[pscustomobject]@{user=$user;pass=$pass;type='VirtualDirectory';" +
                "vdir=$vdir;apppool=''}}}" +
                "$rows|ConvertTo-Json -Compress";

            try
            {
                var startInfo = new ProcessStartInfo
                {
                    FileName = "powershell.exe",
                    Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"" +
                        script.Replace("\"", "\\\"") + "\"",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };

                using (var process = Process.Start(startInfo))
                {
                    if (process == null) return count;
                    string output = process.StandardOutput.ReadToEnd();
                    process.WaitForExit(30000);
                    if (process.ExitCode != 0 || string.IsNullOrWhiteSpace(output))
                        return count;

                    object rows;
                    try
                    {
                        rows = SimpleJsonParser.Parse(output.Trim());
                    }
                    catch
                    {
                        return count;
                    }
                    List<object> array = SimpleJsonParser.AsArray(rows);
                    if (array == null)
                        array = new List<object> { rows };

                    foreach (object rowItem in array)
                    {
                        Dictionary<string, object> row =
                            SimpleJsonParser.AsObject(rowItem);
                        if (row == null) continue;
                        string username = SimpleJsonParser.AsString(
                            SimpleJsonParser.Get(row, "user"));
                        string password = SimpleJsonParser.AsString(
                            SimpleJsonParser.Get(row, "pass"));
                        if (string.IsNullOrEmpty(password)) continue;

                        string type = SimpleJsonParser.AsString(
                            SimpleJsonParser.Get(row, "type"));
                        string vdir = SimpleJsonParser.AsString(
                            SimpleJsonParser.Get(row, "vdir"));
                        string appPool = SimpleJsonParser.AsString(
                            SimpleJsonParser.Get(row, "apppool"));
                        string credentialId = graph.NewId("iiscred",
                            $"{type}|{vdir}|{appPool}|{username}");
                        graph.AddNode(credentialId, new[] { "PHIISCredential" },
                            new Dictionary<string, object>
                            {
                                { "name", $"IISCRED:{username ?? "UNKNOWN"}@{graph.Hostname}" },
                                { "source", "IIS AppCmd" },
                                { "credential_type", type },
                                { "username", username },
                                { "virtual_directory", vdir },
                                { "application_pool", appPool },
                                { "hostname", graph.Hostname }
                            });
                        graph.AddEdge(appCmdNode, credentialId, "PHContainsIISCredential");

                        if (!string.IsNullOrEmpty(username))
                        {
                            graph.AddExtractedCredential(new Dictionary<string, string>
                            {
                                { "source", "IISAppCmd" },
                                { "username", username },
                                { "password", password },
                                { "nodeId", credentialId }
                            });
                        }

                        graph.AddFinding("IISApplicationCredential", "HIGH",
                            $"IIS {type} credential found" +
                            (!string.IsNullOrEmpty(appPool) ? $" for pool {appPool}" :
                                !string.IsNullOrEmpty(vdir) ? $" for virtual directory {vdir}" : ""),
                            "Credential was recovered and is available for authorized LogonUser validation.");
                        count++;
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"IIS AppCmd credential recovery failed: {ex.Message}", "warn");
            }
            return count;
        }

        private int CheckSecurityPackages(GraphBuilder graph)
        {
            int count = 0;
            IntPtr packageArray = IntPtr.Zero;
            try
            {
                uint packageCount;
                int status = EnumerateSecurityPackages(out packageCount, out packageArray);
                if (status != 0 || packageArray == IntPtr.Zero || packageCount == 0)
                    return 0;

                // SecPkgInfoW is an array of structures, not an array of pointers.
                // Keep native traversal bounded and validate each entry before reading strings.
                if (packageCount > 1024)
                    return 0;

                int structureSize = Marshal.SizeOf(typeof(SecurityPackageInfo));
                string currentUserId = graph.NewId("user", Environment.UserName);
                for (uint i = 0; i < packageCount; i++)
                {
                    long offset = checked((long)i * structureSize);
                    if (offset > int.MaxValue)
                        break;

                    IntPtr packagePointer = new IntPtr(
                        packageArray.ToInt64() + offset);
                    SecurityPackageInfo package =
                        (SecurityPackageInfo)Marshal.PtrToStructure(
                            packagePointer, typeof(SecurityPackageInfo));

                    string packageName = package.Name == IntPtr.Zero
                        ? null
                        : Marshal.PtrToStringUni(package.Name);
                    string packageComment = package.Comment == IntPtr.Zero
                        ? null
                        : Marshal.PtrToStringUni(package.Comment);
                    if (string.IsNullOrEmpty(packageName)) continue;

                    string nodeId = graph.NewId("securitypackage", packageName);
                    graph.AddNode(nodeId, new[] { "PHSecurityPackage" },
                        new Dictionary<string, object>
                        {
                            { "name", $"SECPKG:{packageName}@{graph.Hostname}" },
                            { "package_name", packageName },
                            { "package_comment", packageComment },
                            { "rpc_id", package.RpcId },
                            { "max_token", package.MaxToken },
                            { "hostname", graph.Hostname }
                        });
                    graph.AddEdge(currentUserId, nodeId, "PHCanUseSecurityPackage");

                    if (packageName.Equals("NTLM", StringComparison.OrdinalIgnoreCase))
                    {
                        graph.AddFinding("SecurityPackage", "LOW",
                            "NTLM security package is available",
                            "Audit NTLM use and investigate explicit-credential events.");
                    }
                    count++;
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Security-package inventory failed: {ex.Message}", "warn");
            }
            finally
            {
                if (packageArray != IntPtr.Zero)
                    FreeContextBuffer(packageArray);
            }
            return count;
        }
    }
}
