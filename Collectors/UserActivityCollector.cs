using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using SharpPrivHound.Interfaces;
using SharpPrivHound.Utils;

namespace SharpPrivHound.Collectors
{
    public class UserActivityCollector : ICollector
    {
        public string Name => "UserActivity";
        public void PrintConsole(GraphBuilder graph) => CollectorConsole.PrintSection(graph, Name);
        private const uint CF_UNICODETEXT = 13;

        public void Execute(GraphBuilder graph)
        {
            Logger.Status("Collecting User Activity data...");

            ExtractClipboard(graph);
            ExtractRunMRU(graph);
        }

        private void ExtractClipboard(GraphBuilder graph)
        {
            try
            {
                if (NativeMethods.OpenClipboard(IntPtr.Zero))
                {
                    IntPtr hGlobal = NativeMethods.GetClipboardData(CF_UNICODETEXT);
                    if (hGlobal != IntPtr.Zero)
                    {
                        IntPtr lpstr = NativeMethods.GlobalLock(hGlobal);
                        if (lpstr != IntPtr.Zero)
                        {
                            string clipboardText = Marshal.PtrToStringUni(lpstr);
                            NativeMethods.GlobalUnlock(lpstr);

                            if (!string.IsNullOrEmpty(clipboardText))
                            {
                                Logger.Status("Clipboard text found!", "success");
                                graph.AddFinding("Clipboard Contents Found", "MEDIUM", 
                                    "Current clipboard contains text: " + (clipboardText.Length > 50 ? clipboardText.Substring(0, 50) + "..." : clipboardText),
                                    "Clipboard often contains passwords, keys, or sensitive commands.");
                                
                                graph.AddNode(graph.NewId("activity", "Clipboard"), new[] { "PHStoredCredential" }, new Dictionary<string, object>
                                {
                                    { "name", "Current Clipboard" },
                                    { "text_preview", clipboardText.Length > 100 ? clipboardText.Substring(0, 100) : clipboardText }
                                });
                            }
                        }
                    }
                    NativeMethods.CloseClipboard();
                }
            }
            catch (Exception ex)
            {
                Logger.Status($"Error extracting clipboard: {ex.Message}", "error");
            }
        }

        private void ExtractRunMRU(GraphBuilder graph)
        {
            try
            {
                // Current User
                ProcessMRUKey(graph, Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"), "Current User");

                // Check other user hives if loaded in HKEY_USERS
                string[] sids = Registry.Users.GetSubKeyNames();
                foreach (string sid in sids)
                {
                    if (sid.Length < 10 || sid.EndsWith("_Classes")) continue; 
                    ProcessMRUKey(graph, Registry.Users.OpenSubKey($@"{sid}\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"), sid);
                }
            }
            catch { }
        }

        private void ProcessMRUKey(GraphBuilder graph, RegistryKey key, string source)
        {
            if (key == null) return;
            using (key)
            {
                string[] values = key.GetValueNames();
                if (values.Length > 0)
                {
                    foreach (string valName in values)
                    {
                        if (valName == "MRUList") continue;
                        object data = key.GetValue(valName);
                        if (data != null)
                        {
                            string cmd = data.ToString().TrimEnd('\\', '1');
                            if (!string.IsNullOrWhiteSpace(cmd))
                            {
                                graph.AddNode(graph.NewId("activity", $"RunMRU_{source}_{valName}"), new[] { "PHPSHistory" }, new Dictionary<string, object>
                                {
                                    { "name", $"RunMRU: {cmd}" },
                                    { "source", source },
                                    { "command", cmd }
                                });
                            }
                        }
                    }
                }
            }
        }
    }
}
