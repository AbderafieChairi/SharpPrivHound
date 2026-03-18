using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Linq;

namespace SharpPrivHound.Utils
{
    public static class AclHelpers
    {
        public static bool TestWritableAcl(string path, WindowsIdentity identity = null)
        {
            if (string.IsNullOrEmpty(path) || (!File.Exists(path) && !Directory.Exists(path))) return false;

            try
            {
                identity ??= WindowsIdentity.GetCurrent();
                AuthorizationRuleCollection rules;
                if (File.Exists(path))
                {
                    rules = new FileInfo(path).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier));
                }
                else
                {
                    rules = new DirectoryInfo(path).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier));
                }

                var groups = new System.Collections.Generic.HashSet<string>(StringComparer.OrdinalIgnoreCase)
                {
                    "Everyone",
                    "Authenticated Users",
                    "BUILTIN\\Users",
                    identity.Name
                };

                if (identity.Groups != null)
                {
                    foreach (var group in identity.Groups)
                    {
                        try
                        {
                            groups.Add(group.Value); // Add SID
                            var ntAccount = group.Translate(typeof(NTAccount));
                            if (ntAccount != null) groups.Add(ntAccount.Value); // Add Name
                        }
                        catch { }
                    }
                }

                foreach (FileSystemAccessRule rule in rules)
                {
                    if (rule.AccessControlType == AccessControlType.Allow)
                    {
                        bool isWritableRight = (rule.FileSystemRights & FileSystemRights.WriteData) == FileSystemRights.WriteData ||
                                               (rule.FileSystemRights & FileSystemRights.Modify) == FileSystemRights.Modify ||
                                               (rule.FileSystemRights & FileSystemRights.FullControl) == FileSystemRights.FullControl;

                        if (isWritableRight)
                        {
                            try
                            {
                                var sid = rule.IdentityReference.Value;
                                if (groups.Contains(sid)) return true;

                                var ntAccount = rule.IdentityReference.Translate(typeof(NTAccount)).Value;
                                if (groups.Any(g => ntAccount.IndexOf(g, StringComparison.OrdinalIgnoreCase) >= 0))
                                {
                                    return true;
                                }
                            }
                            catch { }
                        }
                    }
                }
            }
            catch
            {
                return false;
            }

            return false;
        }
    }
}
