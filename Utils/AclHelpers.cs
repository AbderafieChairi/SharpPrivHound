using System;
using System.Collections.Generic;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Linq;

namespace SharpPrivHound.Utils
{
    // Which categories of write a principal holds over a securable file/object.
    [Flags]
    public enum FileWriteKind
    {
        None    = 0,
        Content = 1, // WriteData/Modify -> overwrite the file contents
        Dacl    = 2, // WRITE_DAC        -> change the ACL
        Owner   = 4  // WRITE_OWNER      -> take ownership
    }

    public static class AclHelpers
    {
        public sealed class EffectiveWriteAssessment
        {
            public bool MatchingAllow { get; set; }
            public bool MatchingDeny { get; set; }
            public bool EffectiveWritable { get; set; }
            public bool InheritedAllow { get; set; }
            public bool ReparsePoint { get; set; }
            public bool OwnerRightsOnly { get; set; }
            public string Reason { get; set; }
        }
        // Raw access-mask constants (matches PEASS-ng PrivilegedScheduledTasks).
        internal const uint RawFileWriteData  = 0x00000002;
        internal const uint RawFileAppendData = 0x00000004;
        internal const uint RawFileDeleteChild = 0x00000040;
        internal const uint RawWriteDac       = 0x00040000;
        internal const uint RawWriteOwner     = 0x00080000;
        internal const uint RawGenericWrite   = 0x40000000;
        internal const uint RawGenericAll     = 0x10000000;

        internal static readonly HashSet<string> ReplaceableScriptExtensions =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
                ".wsf", ".wsh", ".hta", ".py", ".pl", ".rb",
            };

        // Broad groups whose membership covers every non-admin local user.
        private static readonly HashSet<string> _broadWriteSids =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { "S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-4" }; // Everyone, Auth Users, Users, Interactive

        private static string BroadSidName(string sid)
        {
            switch (sid)
            {
                case "S-1-1-0":      return "Everyone";
                case "S-1-5-11":     return "Authenticated Users";
                case "S-1-5-32-545": return "Users";
                case "S-1-5-4":      return "Interactive";
                default:             return sid;
            }
        }

        private static bool IsRunAccount(string userName, string runAccount)
        {
            if (string.IsNullOrEmpty(runAccount)) return false;
            string ra = runAccount;
            int slash = ra.LastIndexOf('\\');
            if (slash >= 0) ra = ra.Substring(slash + 1);
            return string.Equals(userName, ra, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Which non-admin local users (other than the given run account) can WRITE
        /// the file at <paramref name="path"/>, per its DACL. Returns (user, via)
        /// pairs where 'via' is the user name or the broad group that granted it.
        ///
        /// Only atomic write bits are tested (Write / Delete / WriteDAC / WriteOwner):
        /// the composite rights Modify/FullControl must NOT be AND-matched directly
        /// because they also contain ReadData/Execute bits and would match plain
        /// read-only ACEs. A real Modify/FullControl ACE still matches via its
        /// contained write bits.
        /// </summary>
        public static List<Tuple<LocalAccountHelper.LocalUser, string>> GetNonAdminWriters(
            string path, List<LocalAccountHelper.LocalUser> lowPrivUsers, string runAccount)
        {
            var result = new List<Tuple<LocalAccountHelper.LocalUser, string>>();
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return result;

            try
            {
                var rules = new FileInfo(path).GetAccessControl()
                    .GetAccessRules(true, true, typeof(SecurityIdentifier));
                var writeMask = FileSystemRights.Write |            // WriteData|AppendData|WriteAttributes|WriteExtendedAttributes
                                FileSystemRights.Delete |
                                FileSystemRights.ChangePermissions | // WRITE_DAC
                                FileSystemRights.TakeOwnership;      // WRITE_OWNER
                var seen = new HashSet<string>();

                foreach (FileSystemAccessRule rule in rules)
                {
                    if (rule.AccessControlType != AccessControlType.Allow) continue;
                    if ((rule.FileSystemRights & writeMask) == 0) continue;

                    string sid = (rule.IdentityReference as SecurityIdentifier)?.Value;
                    if (string.IsNullOrEmpty(sid)) continue;

                    if (_broadWriteSids.Contains(sid))
                    {
                        foreach (var u in lowPrivUsers)
                        {
                            if (IsRunAccount(u.Name, runAccount)) continue;
                            if (seen.Add(u.SID)) result.Add(Tuple.Create(u, BroadSidName(sid)));
                        }
                    }
                    else
                    {
                        var u = lowPrivUsers.Find(x => string.Equals(x.SID, sid, StringComparison.OrdinalIgnoreCase));
                        if (u != null && !IsRunAccount(u.Name, runAccount) && seen.Add(u.SID))
                            result.Add(Tuple.Create(u, u.Name));
                    }
                }
            }
            catch { /* unreadable ACL (protected system file) — skip */ }
            return result;
        }

        /// <summary>
        /// Like GetNonAdminWriters, but also reports WHICH categories of write each
        /// non-admin principal holds (Content / Dacl / Owner), using atomic bits:
        ///   Content = WriteData (also set inside Modify/FullControl)
        ///   Dacl    = ChangePermissions (WRITE_DAC)
        ///   Owner   = TakeOwnership (WRITE_OWNER)
        /// </summary>
        public static List<Tuple<LocalAccountHelper.LocalUser, string, FileWriteKind>> GetNonAdminWriteKinds(
            string path, List<LocalAccountHelper.LocalUser> lowPrivUsers, string runAccount)
        {
            var result = new List<Tuple<LocalAccountHelper.LocalUser, string, FileWriteKind>>();
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return result;

            try
            {
                var rules = new FileInfo(path).GetAccessControl()
                    .GetAccessRules(true, true, typeof(SecurityIdentifier));
                // Accumulate kinds per principal SID across its allow ACEs.
                var kinds = new Dictionary<string, FileWriteKind>(StringComparer.OrdinalIgnoreCase);
                var vias  = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

                foreach (FileSystemAccessRule rule in rules)
                {
                    if (rule.AccessControlType != AccessControlType.Allow) continue;
                    var r = rule.FileSystemRights;
                    FileWriteKind k = FileWriteKind.None;
                    if ((r & FileSystemRights.WriteData)         != 0) k |= FileWriteKind.Content;
                    if ((r & FileSystemRights.ChangePermissions) != 0) k |= FileWriteKind.Dacl;
                    if ((r & FileSystemRights.TakeOwnership)     != 0) k |= FileWriteKind.Owner;
                    if (k == FileWriteKind.None) continue;

                    string sid = (rule.IdentityReference as SecurityIdentifier)?.Value;
                    if (string.IsNullOrEmpty(sid)) continue;

                    if (_broadWriteSids.Contains(sid))
                    {
                        foreach (var u in lowPrivUsers)
                        {
                            if (IsRunAccount(u.Name, runAccount)) continue;
                            kinds[u.SID] = (kinds.TryGetValue(u.SID, out var ex) ? ex : FileWriteKind.None) | k;
                            if (!vias.ContainsKey(u.SID)) vias[u.SID] = BroadSidName(sid);
                        }
                    }
                    else
                    {
                        var u = lowPrivUsers.Find(x => string.Equals(x.SID, sid, StringComparison.OrdinalIgnoreCase));
                        if (u == null || IsRunAccount(u.Name, runAccount)) continue;
                        kinds[u.SID] = (kinds.TryGetValue(u.SID, out var ex) ? ex : FileWriteKind.None) | k;
                        if (!vias.ContainsKey(u.SID)) vias[u.SID] = u.Name;
                    }
                }

                foreach (var kv in kinds)
                {
                    var u = lowPrivUsers.Find(x => string.Equals(x.SID, kv.Key, StringComparison.OrdinalIgnoreCase));
                    if (u != null) result.Add(Tuple.Create(u, vias[kv.Key], kv.Value));
                }
            }
            catch { /* unreadable ACL — skip */ }
            return result;
        }

        public static bool TestWritableAcl(string path, WindowsIdentity identity = null)
        {
            return AssessEffectiveWrite(path, identity).EffectiveWritable;
        }

        public static EffectiveWriteAssessment AssessEffectiveWrite(
            string path, WindowsIdentity identity = null)
        {
            var result = new EffectiveWriteAssessment
            {
                Reason = "Path unavailable"
            };
            if (string.IsNullOrWhiteSpace(path))
                return result;

            bool isFile = File.Exists(path);
            bool isDirectory = Directory.Exists(path);
            if (!isFile && !isDirectory)
                return result;

            try
            {
                result.ReparsePoint = (File.GetAttributes(path) &
                    FileAttributes.ReparsePoint) != 0;
            }
            catch
            {
                return result;
            }
            if (result.ReparsePoint)
            {
                result.Reason = "Reparse point; effective write not asserted";
                return result;
            }

            try
            {
                identity = identity ?? WindowsIdentity.GetCurrent();
                var enabled = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                if (identity.User != null)
                    enabled.Add(identity.User.Value);
                enabled.Add(identity.Name);
                if (identity.Groups != null)
                {
                    foreach (IdentityReference group in identity.Groups)
                    {
                        enabled.Add(group.Value);
                        try
                        {
                            IdentityReference translated = group.Translate(typeof(NTAccount));
                            if (translated != null)
                                enabled.Add(translated.Value);
                        }
                        catch { }
                    }
                }

                AuthorizationRuleCollection rules = isFile
                    ? new FileInfo(path).GetAccessControl().GetAccessRules(
                        true, true, typeof(SecurityIdentifier))
                    : new DirectoryInfo(path).GetAccessControl().GetAccessRules(
                        true, true, typeof(SecurityIdentifier));

                foreach (FileSystemAccessRule rule in rules)
                {
                    if (!IdentityMatches(rule.IdentityReference, enabled))
                        continue;

                    FileSystemRights rights = rule.FileSystemRights;
                    bool writeRight =
                        (rights & (FileSystemRights.WriteData |
                                   FileSystemRights.AppendData |
                                   FileSystemRights.Modify |
                                   FileSystemRights.FullControl)) != 0;
                    bool contentRight =
                        (rights & (FileSystemRights.WriteData |
                                   FileSystemRights.AppendData |
                                   FileSystemRights.Modify |
                                   FileSystemRights.FullControl)) != 0;

                    if (rule.IsInherited)
                        result.InheritedAllow |= rule.AccessControlType ==
                                                AccessControlType.Allow && writeRight;

                    if (rule.AccessControlType == AccessControlType.Deny && writeRight)
                    {
                        result.MatchingDeny = true;
                        continue;
                    }
                    if (rule.AccessControlType == AccessControlType.Allow &&
                        writeRight)
                        result.MatchingAllow = true;
                    if (rule.AccessControlType == AccessControlType.Allow &&
                        contentRight &&
                        !result.MatchingDeny)
                        result.EffectiveWritable = true;
                }

                if (result.MatchingDeny)
                {
                    result.EffectiveWritable = false;
                    result.Reason = "Matching deny ACE overrides write Allow ACE";
                    return result;
                }
                if (!result.MatchingAllow)
                {
                    result.Reason = "No matching Allow ACE for write rights";
                    return result;
                }

                result.EffectiveWritable = true;
                result.Reason = "Matching non-inherited or inherited Allow ACE";
            }
            catch (Exception ex)
            {
                result.Reason = ex.GetType().Name;
            }
            return result;
        }

        private static bool IdentityMatches(
            IdentityReference reference, ISet<string> enabled)
        {
            if (reference == null) return false;
            if (enabled.Contains(reference.Value)) return true;
            try
            {
                IdentityReference translated = reference.Translate(typeof(NTAccount));
                return translated != null && enabled.Contains(translated.Value);
            }
            catch
            {
                return false;
            }
        }


        // ── PEASS-ng-style raw security descriptor analysis ──────────────────

        /// <summary>
        /// Builds the set of unprivileged SIDs: well-known low-privilege groups
        /// plus the current user's SID and group SIDs (if not admin/SYSTEM).
        /// Mirrors PEASS-ng PermissionsHelper.GetUnprivilegedTokenSids().
        /// </summary>
        public static HashSet<string> BuildUnprivilegedSids()
        {
            var sids = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "S-1-1-0",      // Everyone
                "S-1-5-4",      // Interactive
                "S-1-5-11",     // Authenticated Users
                "S-1-5-32-545", // BUILTIN\Users
            };

            try
            {
                using (var identity = WindowsIdentity.GetCurrent())
                {
                    var principal = new WindowsPrincipal(identity);
                    var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                    bool isPrivileged = principal.IsInRole(adminSid) ||
                        (identity.User != null && IsPrivilegedServiceSid(identity.User.Value));

                    if (!isPrivileged && identity.User != null)
                        sids.Add(identity.User.Value);

                    if (identity.Groups != null)
                    {
                        foreach (IdentityReference group in identity.Groups)
                        {
                            var sid = group as SecurityIdentifier;
                            if (sid != null && principal.IsInRole(sid) &&
                                !sid.Equals(adminSid) && !IsPrivilegedServiceSid(sid.Value))
                            {
                                sids.Add(sid.Value);
                            }
                        }
                    }
                }
            }
            catch { }

            return sids;
        }

        private static bool IsPrivilegedServiceSid(string sid)
        {
            return string.Equals(sid, "S-1-5-18", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(sid, "S-1-5-19", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(sid, "S-1-5-20", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Parses a raw DACL and returns the first unprivileged SID that holds
        /// the desired access rights. Respects deny-before-allow ordering and
        /// recognises GENERIC_ALL / GENERIC_WRITE.
        /// Mirrors PEASS-ng PrivilegedScheduledTasks.FindWriteTrustee().
        /// </summary>
        public static string FindWriteTrustee(
            RawSecurityDescriptor descriptor, ISet<string> enabledSids, uint desiredRights)
        {
            if (descriptor == null || enabledSids == null || enabledSids.Count == 0 || desiredRights == 0)
                return null;

            if ((descriptor.ControlFlags & ControlFlags.DiscretionaryAclPresent) == 0 ||
                descriptor.DiscretionaryAcl == null)
            {
                return enabledSids.Contains("S-1-1-0") ? "S-1-1-0" : null;
            }

            foreach (uint desiredRight in IndividualRights(desiredRights))
            {
                foreach (GenericAce ace in descriptor.DiscretionaryAcl)
                {
                    if ((ace.AceFlags & AceFlags.InheritOnly) != 0) continue;

                    var qualifiedAce = ace as QualifiedAce;
                    var knownAce = ace as KnownAce;
                    if (qualifiedAce == null || knownAce == null ||
                        qualifiedAce.SecurityIdentifier == null ||
                        !enabledSids.Contains(qualifiedAce.SecurityIdentifier.Value) ||
                        !GrantsRight(unchecked((uint)knownAce.AccessMask), desiredRight))
                        continue;

                    if (qualifiedAce.AceQualifier == AceQualifier.AccessDenied)
                        break;

                    if (qualifiedAce.AceQualifier == AceQualifier.AccessAllowed)
                        return qualifiedAce.SecurityIdentifier.Value;
                }
            }

            return null;
        }

        /// <summary>
        /// Which non-admin local users (other than the given run account) can WRITE the
        /// securable described by <paramref name="descriptor"/> — used for a service's
        /// registry key (HKLM\...\Services\&lt;name&gt;). Mirrors GetNonAdminWriters but
        /// works off a RawSecurityDescriptor rather than a file DACL. Tests the same
        /// write primitives as the single-trustee registry check (KEY_SET_VALUE /
        /// WRITE_DAC / WRITE_OWNER). Returns (user, via) where 'via' is the user name or
        /// the broad group (Users / Authenticated Users / Everyone / Interactive) that
        /// granted it.
        /// </summary>
        public static List<Tuple<LocalAccountHelper.LocalUser, string>> GetNonAdminRegistryWriters(
            RawSecurityDescriptor descriptor, List<LocalAccountHelper.LocalUser> lowPrivUsers, string runAccount)
        {
            var result = new List<Tuple<LocalAccountHelper.LocalUser, string>>();
            if (descriptor == null || lowPrivUsers == null || lowPrivUsers.Count == 0) return result;

            var seen = new HashSet<string>();

            void GrantBroad(string sid)
            {
                foreach (var u in lowPrivUsers)
                    if (!IsRunAccount(u.Name, runAccount) && seen.Add(u.SID))
                        result.Add(Tuple.Create(u, BroadSidName(sid)));
            }

            // No DACL present => everyone has full control.
            if ((descriptor.ControlFlags & ControlFlags.DiscretionaryAclPresent) == 0 ||
                descriptor.DiscretionaryAcl == null)
            {
                GrantBroad("S-1-1-0");
                return result;
            }

            foreach (GenericAce ace in descriptor.DiscretionaryAcl)
            {
                if ((ace.AceFlags & AceFlags.InheritOnly) != 0) continue;

                var qa = ace as QualifiedAce;
                var ka = ace as KnownAce;
                if (qa == null || ka == null || qa.SecurityIdentifier == null) continue;
                if (qa.AceQualifier != AceQualifier.AccessAllowed) continue;

                uint mask = unchecked((uint)ka.AccessMask);
                bool grantsWrite = GrantsRight(mask, RawFileWriteData) ||
                                   GrantsRight(mask, RawWriteDac) ||
                                   GrantsRight(mask, RawWriteOwner);
                if (!grantsWrite) continue;

                string sid = qa.SecurityIdentifier.Value;
                if (_broadWriteSids.Contains(sid))
                {
                    GrantBroad(sid);
                }
                else
                {
                    var u = lowPrivUsers.Find(x => string.Equals(x.SID, sid, StringComparison.OrdinalIgnoreCase));
                    if (u != null && !IsRunAccount(u.Name, runAccount) && seen.Add(u.SID))
                        result.Add(Tuple.Create(u, u.Name));
                }
            }

            return result;
        }

        /// <summary>
        /// Checks a task's SDDL for control vectors: writable definition,
        /// changeable permissions, changeable ownership, or unprivileged owner.
        /// Mirrors PEASS-ng PrivilegedScheduledTasks.FindTaskControlReason().
        /// </summary>
        public static string FindTaskControlReason(
            RawSecurityDescriptor descriptor, ISet<string> enabledSids)
        {
            if (descriptor == null || enabledSids == null || enabledSids.Count == 0)
                return null;

            string trustee = FindWriteTrustee(descriptor, enabledSids, RawFileWriteData);
            if (!string.IsNullOrEmpty(trustee))
                return "task definition is writable by " + trustee;

            trustee = FindWriteTrustee(descriptor, enabledSids, RawWriteDac);
            if (!string.IsNullOrEmpty(trustee))
                return "task permissions can be changed by " + trustee;

            trustee = FindWriteTrustee(descriptor, enabledSids, RawWriteOwner);
            if (!string.IsNullOrEmpty(trustee))
                return "task ownership can be changed by " + trustee;

            if (descriptor.Owner != null && enabledSids.Contains(descriptor.Owner.Value))
                return "task is owned by " + descriptor.Owner.Value + " (the owner can change its permissions)";

            return null;
        }

        /// <summary>
        /// Returns a human-readable reason if the target path is writable by an
        /// unprivileged SID, or null if it is not. Checks:
        ///   1. File exists: file ACL for write/DAC/owner; script extensions also
        ///      check append; then parent dir for file-replacement rights.
        ///   2. File missing but parent exists: parent dir for file-creation rights.
        /// Mirrors PEASS-ng PrivilegedScheduledTasks.GetWritableTargetReason().
        /// </summary>
        public static string GetWritableTargetReason(string displayPath, ISet<string> unprivilegedSids)
        {
            if (!IsPathOnLocalDrive(displayPath) || unprivilegedSids == null || unprivilegedSids.Count == 0)
                return null;

            try
            {
                string accessPath = GetAccessPath(displayPath);
                if (File.Exists(accessPath))
                {
                    var descriptor = GetFileSecurityDescriptor(accessPath);
                    string trustee = FindWriteTrustee(descriptor, unprivilegedSids,
                        RawFileWriteData | RawWriteDac | RawWriteOwner);

                    if (string.IsNullOrEmpty(trustee) &&
                        ReplaceableScriptExtensions.Contains(Path.GetExtension(accessPath)))
                    {
                        trustee = FindWriteTrustee(descriptor, unprivilegedSids, RawFileAppendData);
                    }

                    if (!string.IsNullOrEmpty(trustee))
                        return "file is writable by " + trustee;

                    string parent = Path.GetDirectoryName(accessPath);
                    string replaceTrustee = GetDirectoryReplacementTrustee(parent, unprivilegedSids);
                    return string.IsNullOrEmpty(replaceTrustee)
                        ? null
                        : "parent permits file replacement by " + replaceTrustee;
                }

                string missingParent = Path.GetDirectoryName(accessPath);
                if (string.IsNullOrEmpty(missingParent) || !Directory.Exists(missingParent))
                    return null;

                string createTrustee = FindWriteTrustee(
                    GetDirectorySecurityDescriptor(missingParent), unprivilegedSids,
                    RawFileWriteData | RawWriteDac | RawWriteOwner);
                return string.IsNullOrEmpty(createTrustee)
                    ? null
                    : "missing target can be created by " + createTrustee;
            }
            catch { return null; }
        }

        private static string GetDirectoryReplacementTrustee(string dirPath, ISet<string> sids)
        {
            if (string.IsNullOrEmpty(dirPath) || !Directory.Exists(dirPath)) return null;
            var desc = GetDirectorySecurityDescriptor(dirPath);

            string controlTrustee = FindWriteTrustee(desc, sids, RawWriteDac | RawWriteOwner);
            if (!string.IsNullOrEmpty(controlTrustee)) return controlTrustee;

            string createTrustee = FindWriteTrustee(desc, sids, RawFileWriteData);
            string deleteTrustee = FindWriteTrustee(desc, sids, RawFileDeleteChild);
            if (string.IsNullOrEmpty(createTrustee) || string.IsNullOrEmpty(deleteTrustee))
                return null;

            return createTrustee.Equals(deleteTrustee, StringComparison.OrdinalIgnoreCase)
                ? createTrustee
                : createTrustee + " and " + deleteTrustee;
        }

        private static IEnumerable<uint> IndividualRights(uint rights)
        {
            uint[] candidates = { RawFileWriteData, RawFileAppendData, RawFileDeleteChild, RawWriteDac, RawWriteOwner };
            foreach (uint c in candidates)
                if ((rights & c) != 0) yield return c;
        }

        private static bool GrantsRight(uint mask, uint desiredRight)
        {
            if ((mask & RawGenericAll) != 0 || (mask & desiredRight) != 0)
                return true;
            return (mask & RawGenericWrite) != 0 &&
                   (desiredRight == RawFileWriteData || desiredRight == RawFileAppendData);
        }

        private static RawSecurityDescriptor GetFileSecurityDescriptor(string path)
        {
            byte[] bin = File.GetAccessControl(path, AccessControlSections.Access | AccessControlSections.Owner)
                .GetSecurityDescriptorBinaryForm();
            return bin == null || bin.Length == 0 ? null : new RawSecurityDescriptor(bin, 0);
        }

        private static RawSecurityDescriptor GetDirectorySecurityDescriptor(string path)
        {
            byte[] bin = Directory.GetAccessControl(path, AccessControlSections.Access | AccessControlSections.Owner)
                .GetSecurityDescriptorBinaryForm();
            return bin == null || bin.Length == 0 ? null : new RawSecurityDescriptor(bin, 0);
        }

        /// <summary>
        /// On a 32-bit process running on 64-bit Windows, translates System32
        /// paths to Sysnative so the real files are checked.
        /// </summary>
        internal static string GetAccessPath(string displayPath)
        {
            if (!Environment.Is64BitOperatingSystem || Environment.Is64BitProcess)
                return displayPath;

            string sysRoot = Environment.GetEnvironmentVariable("SystemRoot");
            if (string.IsNullOrEmpty(sysRoot)) return displayPath;

            string system32 = Path.Combine(sysRoot.TrimEnd('\\'), "System32") + "\\";
            if (!displayPath.StartsWith(system32, StringComparison.OrdinalIgnoreCase))
                return displayPath;

            return Path.Combine(sysRoot, "Sysnative") + "\\" + displayPath.Substring(system32.Length);
        }

        private static bool IsPathOnLocalDrive(string path)
        {
            if (string.IsNullOrEmpty(path) || path.Length < 3 ||
                !char.IsLetter(path[0]) || path[1] != ':' || path[2] != '\\')
                return false;
            if (path.StartsWith(@"\\", StringComparison.Ordinal)) return false;
            try
            {
                string root = Path.GetPathRoot(path);
                if (string.IsNullOrEmpty(root)) return false;
                var dt = new DriveInfo(root).DriveType;
                return dt != DriveType.Network && dt != DriveType.NoRootDirectory && dt != DriveType.Unknown;
            }
            catch { return false; }
        }
    }
}
