using System.Collections.Generic;

namespace SharpPrivHound.Collectors.NamedPipes
{
    internal class NamedPipeInfo
    {
        public string Name { get; }
        public string Sddl { get; }
        public string OwnerSid { get; set; }
        public int ServerPid { get; set; }

        public NamedPipeInfo(string name, string sddl, int serverPid = 0)
        {
            Name = name;
            Sddl = sddl;
            ServerPid = serverPid;
        }
    }

    internal class NamedPipeSecurityIssue
    {
        public string Name { get; }
        public string Sddl { get; }
        public string OwnerSid { get; set; }
        public int ServerPid { get; set; }
        public List<PipeAce> LowPrivAces { get; } = new List<PipeAce>();
        // ACEs that grant an unprivileged principal FILE_CREATE_PIPE_INSTANCE (0x0004),
        // enabling named-pipe instance creation / squatting (pre-create a well-known pipe).
        public List<PipeAce> CreateInstanceAces { get; } = new List<PipeAce>();
        public List<PipeProcessInfo> ServerProcesses { get; } = new List<PipeProcessInfo>();
        public bool HasPrivilegedServer => ServerProcesses.Exists(p => p.IsHighPrivilege);

        public NamedPipeSecurityIssue(string name, string sddl, int serverPid = 0)
        {
            Name = name;
            Sddl = sddl;
            ServerPid = serverPid;
        }
    }

    internal class PipeAce
    {
        public string Principal { get; set; } = "";
        public string Sid { get; set; } = "";
        public string Rights { get; set; } = "";
        public bool IsWrite { get; set; }
        public bool IsCreateInstance { get; set; }
    }

    internal class PipeProcessInfo
    {
        public int Pid { get; set; }
        public string ProcessName { get; set; } = "";
        public string UserName { get; set; } = "";
        public string UserSid { get; set; } = "";
        public bool IsHighPrivilege { get; set; }
    }
}
