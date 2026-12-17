# PrivHound - Prebuilt Cypher Queries for BloodHound
# Import these as custom searches in BloodHound UI
# Navigate to: Explore → Cypher tab → paste and run
#
# NOTE: BloodHound CE's Cypher engine may not support property access
# (e.g., n.property_name) on OpenGraph custom nodes. If a "Table View"
# query returns "No results", use the graph/path version instead.

# ─────────────────────────────────────────────────
# DISCOVERY: Show the full PrivHound attack graph
# ─────────────────────────────────────────────────

## All PrivHound paths to SYSTEM
MATCH p=(u:PHUser)-[*1..5]->(t:PHPrivTarget)
WHERE t.account = "NT AUTHORITY\\SYSTEM"
RETURN *

## All PrivHound paths to Local Admin
MATCH p=(u:PHUser)-[*1..5]->(t:PHPrivTarget)
WHERE t.account = "BUILTIN\\Administrators"
RETURN *

## Full PrivHound graph (all nodes and edges)
MATCH ()-[r1:PHCanModifyService|PHCanChangeServiceConf|PHCanWriteService|PHCanStartService|PHCanStopService|PHCanWriteServiceBinary|PHCanHijackPath|PHCanWriteTo|PHDLLHijackTo|PHCanExploit|PHHasPrivilege|PHCanEscalateTo|PHCanWriteTaskBinary|PHCanWriteTaskScript|PHCanPlantTaskBinary|PHUnquotedTaskPath|PHCanChangeTaskDefinition|PHCanControlTask|PHCanChangeTaskRunAs|PHCanChangeTaskActions|PHCanChangeTaskSettings|PHCanChangeTaskACL|PHCanTakeTaskOwnership|PHCanWriteAutorun|PHCanModifyRegKey|PHCanReadCreds|PHHasStoredCreds|PHCanDecryptGPP|PHCanReadHistory|PHCanAccessFile|PHCanBypassUAC|PHCanWriteProgDir|PHCanLoginAs|PHMemberOf|PHHostsBinaryFor|PHRunsAsUser|PHRunsAs|PHEscalatesTo|PHExecutesAs|PHHosts|PHHasSessionOn|PHCanReadProtected|PHCanExtractHashes|PHCanWriteProtected|PHCanInjectInto|PHCanLoginViaRunas|PHCanAccessProfile|PHProfileContains|PHContainsCreds|PHCanRequestJIT|PHGrantsTempAdmin|PHCanExploitSpooler|PHCanExploitWSUS|PHCanReadNAA|PHCanHijackCOM|PHCanImpersonatePipe|PHHasCachedCreds|PHCanModifyWMI|PHCanRelayWebClient|PHCanWriteRecoveryBin|PHCanAccessShadowCopy|PHContainsSensitiveFile|PHCanReadGPPPassword|PHCanReadUnattended|PHCanReadHiveBackup|PHContainsCredentials|PHCanRecover|PHCanExecute|PHCanWritePipe|PHServes]->()
RETURN *

# ─────────────────────────────────────────────────
# SERVICES: Weak permissions and writable binaries
# ─────────────────────────────────────────────────

## Modifiable services running as SYSTEM (current user, SDDL change-config)
MATCH (u:PHUser)-[r1:PHCanModifyService]->(s:PHService)-[r2:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## Services with writable binaries (current user)
MATCH (u:PHUser)-[r1:PHCanWriteServiceBinary]->(s:PHService)-[r2:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## Services whose binary is writable by ANY local user (cross-user) -> SYSTEM
MATCH (lu)-[r1:PHCanWriteServiceBinary]->(s:PHService)-[r2:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## Non-admin users who can replace a service binary (cross-user)
MATCH (lu:PHLocalUser)-[r1:PHCanWriteServiceBinary]->(s:PHService)
WHERE lu.is_admin = false
RETURN *

## List all vulnerable services (current-user checks)
MATCH (u:PHUser)-[r1:PHCanModifyService|PHCanWriteServiceBinary]->(s:PHService)
RETURN *

# ── Per-user granular service privileges (attribution to any local user) ──
# Edge kinds emitted by AttributeServicePrivsToLowPrivUsers:
#   PHCanChangeServiceConf (DC)         - takeover: repoint the binary -> RunAs account
#   PHCanWriteService      (WD/WO/GA/GW)- takeover: rewrite DACL/owner
#   PHCanStartService      (RP)         - start the service
#   PHCanStopService       (WP)         - stop the service

## Any local user who can change a service config -> SYSTEM (takeover path)
MATCH (lu)-[r1:PHCanChangeServiceConf]->(s:PHService)-[r2:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## Any local user who can write a service object (DACL/owner) -> SYSTEM
MATCH (lu)-[r1:PHCanWriteService]->(s:PHService)-[r2:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## All service-takeover edges (change-config OR write) by any user
MATCH (lu)-[r1:PHCanChangeServiceConf|PHCanWriteService]->(s:PHService)
RETURN *

## Who can start/stop which services
MATCH (lu)-[r1:PHCanStartService|PHCanStopService]->(s:PHService)
RETURN *

## Every granular service privilege edge (all four kinds)
MATCH (lu)-[r1:PHCanChangeServiceConf|PHCanWriteService|PHCanStartService|PHCanStopService]->(s:PHService)
RETURN *

## Cross-user: a NON-admin (not the scanning user) who can take over a SYSTEM service
MATCH (lu:PHLocalUser)-[r1:PHCanChangeServiceConf|PHCanWriteService]->(s:PHService)-[r2:PHRunsAs]->(t:PHPrivTarget)
WHERE lu.is_admin = false
RETURN *

## Non-SYSTEM service accounts → local user → admin
MATCH (u:PHUser)-[r1:PHCanModifyService|PHCanWriteServiceBinary]->(s:PHService)-[r2:PHRunsAsUser]->(lu:PHLocalUser)-[r3:PHMemberOf]->(t:PHPrivTarget)
RETURN *

# ─────────────────────────────────────────────────
# UNQUOTED PATHS
# ─────────────────────────────────────────────────

## Unquoted service path hijacking opportunities
MATCH (u:PHUser)-[r1:PHCanHijackPath]->(uq:PHUnquotedPath)-[r2:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## List unquoted paths
MATCH (u:PHUser)-[r1:PHCanHijackPath]->(uq:PHUnquotedPath)
RETURN *

# ─────────────────────────────────────────────────
# DLL HIJACKING
# ─────────────────────────────────────────────────

## Writable PATH directories (DLL hijack)
MATCH (u:PHUser)-[r1:PHCanWriteTo]->(d:PHWritablePath)-[r2:PHDLLHijackTo]->(t:PHPrivTarget)
RETURN *

## List writable PATH dirs
MATCH (u:PHUser)-[r1:PHCanWriteTo]->(d:PHWritablePath)
RETURN *

# ─────────────────────────────────────────────────
# TOKEN PRIVILEGES
# ─────────────────────────────────────────────────

## Dangerous token privileges → SYSTEM
MATCH (u:PHUser)-[r1:PHHasPrivilege]->(priv:PHTokenPrivilege)-[r2:PHCanEscalateTo]->(t:PHPrivTarget)
RETURN *

## List dangerous privileges
MATCH (u:PHUser)-[r1:PHHasPrivilege]->(priv:PHTokenPrivilege)
RETURN *

## SeBackup: privilege → SAM/SYSTEM hives → hash extraction → admin
MATCH (u:PHUser)-[r1:PHHasPrivilege]->(priv:PHTokenPrivilege)-[r2:PHCanReadProtected]->(f:PHSensitiveFile)-[r3:PHCanExtractHashes]->(t:PHPrivTarget)
RETURN *

## SeDebug: privilege → process injection → SYSTEM
MATCH (u:PHUser)-[r1:PHHasPrivilege]->(priv:PHTokenPrivilege)-[r2:PHCanInjectInto]->(t:PHPrivTarget)
RETURN *

## SeRestore: privilege → write protected files → SYSTEM
MATCH (u:PHUser)-[r1:PHHasPrivilege]->(priv:PHTokenPrivilege)-[r2:PHCanWriteProtected]->(t:PHPrivTarget)
RETURN *

# ─────────────────────────────────────────────────
# REGISTRY & MISCONFIGURATIONS
# ─────────────────────────────────────────────────

## AlwaysInstallElevated path
MATCH (u:PHUser)-[r1:PHCanExploit]->(r:PHRegistryMisconfig)-[r2:PHEscalatesTo]->(t:PHPrivTarget)
RETURN *

## Writable service registry keys
MATCH (u:PHUser)-[r1:PHCanModifyRegKey]->(rk:PHWritableRegKey)-[r2:PHRunsAs]->(t:PHPrivTarget)
RETURN *

# ─────────────────────────────────────────────────
# SCHEDULED TASKS & AUTORUNS
# ─────────────────────────────────────────────────

# Scheduled-task edge conventions (TaskCollector):
#   PHCanWriteTaskBinary     - can replace the task's on-disk binary
#   PHCanWriteTaskScript     - can replace/modify a script referenced in arguments
#   PHCanPlantTaskBinary     - executable is missing; can plant payload in parent dir
#   PHUnquotedTaskPath       - unquoted executable path with spaces (T1574.009)
#   PHCanChangeTaskDefinition- task SDDL allows rewriting the task definition
#   PHCanChangeTaskRunAs     - can rewrite the definition's principal (RunAs)   \
#   PHCanChangeTaskActions   - can rewrite the definition's actions             |  all three
#   PHCanChangeTaskSettings  - can rewrite the definition's settings            /  from content-write
#   PHCanChangeTaskACL       - can change the task's DACL        (WRITE_DAC)
#   PHCanTakeTaskOwnership   - can take ownership of the task    (WRITE_OWNER)
#   PHCanControlTask         - generic task control vector (SDDL owner)

## Writable scheduled task binaries → SYSTEM (current user)
MATCH (u:PHUser)-[r1:PHCanWriteTaskBinary]->(task:PHScheduledTask)-[r2:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## Writable task scripts (arguments) → SYSTEM
MATCH (u)-[r1:PHCanWriteTaskScript]->(task:PHScheduledTask)-[r2:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## Missing task executable (plantable payload) → SYSTEM
MATCH (u)-[r1:PHCanPlantTaskBinary]->(task:PHScheduledTask)-[r2:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## Unquoted task path with spaces
MATCH (u)-[r1:PHUnquotedTaskPath]->(task:PHScheduledTask)-[r2:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## Task SDDL: writable definition → SYSTEM
MATCH (u)-[r1:PHCanChangeTaskDefinition]->(task:PHScheduledTask)-[r2:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## Task binary writable by ANY local user (cross-user) → SYSTEM
MATCH (lu)-[r1:PHCanWriteTaskBinary]->(task:PHScheduledTask)-[r2:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## Who can change a task's RunAs account → SYSTEM
MATCH (lu)-[r1:PHCanChangeTaskRunAs]->(task:PHScheduledTask)-[r2:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## Who can change a task's actions → SYSTEM
MATCH (lu)-[r1:PHCanChangeTaskActions]->(task:PHScheduledTask)-[r2:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## Who can change a task's settings → SYSTEM
MATCH (lu)-[r1:PHCanChangeTaskSettings]->(task:PHScheduledTask)-[r2:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## Who can change a task's ACL (WRITE_DAC) → SYSTEM
MATCH (lu)-[r1:PHCanChangeTaskACL]->(task:PHScheduledTask)-[r2:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## Who can take ownership of a task (WRITE_OWNER) → SYSTEM
MATCH (lu)-[r1:PHCanTakeTaskOwnership]->(task:PHScheduledTask)-[r2:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## Any task definition change (RunAs/Actions/Settings/ACL/Ownership) → SYSTEM
MATCH (lu)-[r1:PHCanChangeTaskRunAs|PHCanChangeTaskActions|PHCanChangeTaskSettings|PHCanChangeTaskACL|PHCanTakeTaskOwnership]->(task:PHScheduledTask)-[r2:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## All task-takeover edges (binary/script/plant/definition/unquoted/any right), any user
MATCH (lu)-[r1:PHCanWriteTaskBinary|PHCanWriteTaskScript|PHCanPlantTaskBinary|PHUnquotedTaskPath|PHCanChangeTaskDefinition|PHCanChangeTaskRunAs|PHCanChangeTaskActions|PHCanChangeTaskSettings|PHCanChangeTaskACL|PHCanTakeTaskOwnership|PHCanControlTask]->(task:PHScheduledTask)
RETURN *

## Non-admin users who can take over a scheduled task
MATCH (lu:PHLocalUser)-[r1:PHCanWriteTaskBinary|PHCanWriteTaskScript|PHCanPlantTaskBinary|PHCanChangeTaskRunAs|PHCanChangeTaskActions|PHCanChangeTaskSettings|PHCanChangeTaskACL|PHCanTakeTaskOwnership]->(task:PHScheduledTask)
WHERE lu.is_admin = false
RETURN *

## Writable autorun executables
MATCH (u:PHUser)-[r1:PHCanWriteAutorun]->(ar:PHAutoRun)-[r2:PHExecutesAs]->()
RETURN *

# ─────────────────────────────────────────────────
# CREDENTIALS
# ─────────────────────────────────────────────────

## Stored/cached credentials
MATCH (u:PHUser)-[r1:PHHasStoredCreds|PHCanReadCreds]->(c:PHStoredCredential)
RETURN *

## cmdkey → runas /savecred → local user → admin
MATCH (u:PHUser)-[r1:PHHasStoredCreds]->(c:PHStoredCredential)-[r2:PHCanLoginViaRunas]->(lu:PHLocalUser)-[r3:PHMemberOf]->(t:PHPrivTarget)
RETURN *

# ─────────────────────────────────────────────────
# GPP PASSWORDS
# ─────────────────────────────────────────────────

## GPP cached password files → credential pipeline → admin
MATCH (u:PHUser)-[r1:PHCanDecryptGPP]->(g:PHGPPPassword)-[r2:PHCanLoginAs]->(lu:PHLocalUser)-[r3:PHMemberOf]->(t:PHPrivTarget)
RETURN *

## List GPP password files (legacy edge)
MATCH (u:PHUser)-[r1:PHCanDecryptGPP]->(g:PHGPPPassword)
RETURN *

## Readable GPP password files (InterestingFiles collector)
MATCH (u)-[r1:PHCanReadGPPPassword]->(g:PHGPPPassword)
RETURN *

## GPP password files → any credential path
MATCH (u)-[r1:PHCanReadGPPPassword|PHCanDecryptGPP]->(g:PHGPPPassword)
RETURN *

# ─────────────────────────────────────────────────
# CREDENTIAL LOGIN PATHS (multi-hop)
# ─────────────────────────────────────────────────

## Credential login paths (cleartext creds → user login)
MATCH (u:PHUser)-[r1:PHCanReadCreds|PHCanDecryptGPP|PHCanReadGPPPassword|PHCanReadUnattended|PHCanReadHiveBackup]->(c)-[r2:PHCanLoginAs]->(lu:PHLocalUser)
RETURN *

## Credential paths to Admin
MATCH (u:PHUser)-[r1:PHCanReadCreds|PHCanDecryptGPP|PHCanReadGPPPassword|PHCanReadUnattended|PHCanReadHiveBackup]->(c)-[r2:PHCanLoginAs]->(lu:PHLocalUser)-[r3:PHMemberOf]->(t:PHPrivTarget)
RETURN *

## Full credential escalation chain (any source with embedded creds)
MATCH p=(u:PHUser)-[*1..6]->(t:PHPrivTarget)
WHERE any(r IN relationships(p) WHERE type(r) = "PHCanLoginAs")
RETURN *

## Credential pipeline: file with embedded creds → login → admin
MATCH (u:PHUser)-[r1:PHCanReadHistory|PHCanAccessFile]->(f)-[r2:PHContainsCreds]->(f)-[r3:PHCanLoginAs]->(lu:PHLocalUser)-[r4:PHMemberOf]->(t:PHPrivTarget)
RETURN *

## List local users with valid credentials
MATCH (c)-[r1:PHCanLoginAs]->(lu:PHLocalUser)
RETURN *

# ─────────────────────────────────────────────────
# WRITABLE PROGRAM DIRS → SERVICE/TASK
# ─────────────────────────────────────────────────

## Writable program dir → service binary → SYSTEM
MATCH (u:PHUser)-[r1:PHCanWriteProgDir]->(d:PHWritableProgramDir)-[r2:PHHostsBinaryFor]->(s:PHService)-[r3:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## Writable program dir → scheduled task binary → SYSTEM
MATCH (u:PHUser)-[r1:PHCanWriteProgDir]->(d:PHWritableProgramDir)-[r2:PHHostsBinaryFor]->(task:PHScheduledTask)-[r3:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## Writable directories in Program Files (all)
MATCH (u:PHUser)-[r1:PHCanWriteProgDir]->(d:PHWritableProgramDir)
RETURN *

# ─────────────────────────────────────────────────
# CROSS-USER PROFILES
# ─────────────────────────────────────────────────

## Accessible cross-user profiles with sensitive files
MATCH (u:PHUser)-[r1:PHCanAccessProfile]->(prof:PHUserProfile)-[r2:PHProfileContains]->(f:PHSensitiveFile)
RETURN *

## Cross-user profile files that contain credentials (self-edge)
MATCH (u:PHUser)-[r1:PHCanAccessProfile]->(prof:PHUserProfile)-[r2:PHProfileContains]->(f:PHSensitiveFile)-[r3:PHContainsCreds]->(f)
RETURN *

## Cross-user profile → creds → login → admin (full chain)
MATCH (u:PHUser)-[r1:PHCanAccessProfile]->(prof:PHUserProfile)-[r2:PHProfileContains]->(f:PHSensitiveFile)-[r3:PHCanLoginAs]->(lu:PHLocalUser)-[r4:PHMemberOf]->(t:PHPrivTarget)
RETURN *

## Cross-user profile → creds → login → admin (via any path length)
MATCH p=(u:PHUser)-[*1..6]->(t:PHPrivTarget)
WHERE any(r IN relationships(p) WHERE type(r) = "PHCanAccessProfile")
  AND any(r IN relationships(p) WHERE type(r) = "PHCanLoginAs")
RETURN *

# ─────────────────────────────────────────────────
# UNATTENDED INSTALL FILES
# ─────────────────────────────────────────────────

## Unattend files with credentials → credential pipeline → admin (legacy edge)
MATCH (u:PHUser)-[r1:PHCanReadCreds]->(f:PHUnattendFile)-[r2:PHCanLoginAs]->(lu:PHLocalUser)-[r3:PHMemberOf]->(t:PHPrivTarget)
RETURN *

## List unattend files (legacy edge)
MATCH (u:PHUser)-[r1:PHCanReadCreds]->(f:PHUnattendFile)
RETURN *

## Readable unattended install files (InterestingFiles collector)
MATCH (u)-[r1:PHCanReadUnattended]->(f:PHUnattendedFile)
RETURN *

## Unattended files with passwords → SYSTEM
MATCH (u)-[r1:PHCanReadUnattended]->(f:PHUnattendedFile)-[r2:PHContainsCredentials]->(t:PHPrivTarget)
RETURN *

## Unattended files (both legacy and new node kinds)
MATCH (u)-[r1:PHCanReadCreds|PHCanReadUnattended]->(f)
WHERE any(k IN labels(f) WHERE k IN ["PHUnattendFile", "PHUnattendedFile"])
RETURN *

# ─────────────────────────────────────────────────
# POWERSHELL HISTORY
# ─────────────────────────────────────────────────

## PowerShell history with embedded credentials (self-edge)
MATCH (u:PHUser)-[r1:PHCanReadHistory]->(h:PHPSHistory)-[r2:PHContainsCreds]->(h)
RETURN *

## PowerShell history → credential login → admin
MATCH (u:PHUser)-[r1:PHCanReadHistory]->(h:PHPSHistory)-[r2:PHCanLoginAs]->(lu:PHLocalUser)-[r3:PHMemberOf]->(t:PHPrivTarget)
RETURN *

## PowerShell history and transcript files
MATCH (u:PHUser)-[r1:PHCanReadHistory]->(h:PHPSHistory)
RETURN *

# ─────────────────────────────────────────────────
# SENSITIVE FILES
# ─────────────────────────────────────────────────

## Accessible sensitive files
MATCH (u:PHUser)-[r1:PHCanAccessFile]->(f:PHSensitiveFile)
RETURN *

## Sensitive files with embedded credentials (self-edge)
MATCH (u:PHUser)-[r1:PHCanAccessFile]->(f:PHSensitiveFile)-[r2:PHContainsCreds]->(f)
RETURN *

## Sensitive file → credential login → admin
MATCH (u:PHUser)-[r1:PHCanAccessFile]->(f:PHSensitiveFile)-[r2:PHCanLoginAs]->(lu:PHLocalUser)-[r3:PHMemberOf]->(t:PHPrivTarget)
RETURN *

# ─────────────────────────────────────────────────
# UAC BYPASS
# ─────────────────────────────────────────────────

## UAC bypass opportunities → admin
MATCH (u:PHUser)-[r1:PHCanBypassUAC]->(uac:PHUACBypass)-[r2:PHEscalatesTo]->(t:PHPrivTarget)
RETURN *

# ─────────────────────────────────────────────────
# CROSS-PLATFORM: Link to existing BloodHound AD data
# ─────────────────────────────────────────────────

## Find AD users that have local privesc paths
## (requires both SharpHound and PrivHound data)
MATCH (adUser:User)-[:HasSession]->(comp:Computer)
WHERE comp.name CONTAINS toUpper(
  [(ep:PHEndpoint) | ep.hostname][0]
)
MATCH p2=(phu:PHUser)-[*1..5]->(target:PHPrivTarget)
RETURN adUser.name AS ADUser, p2

## Endpoints with PrivHound findings + AD context
MATCH (ep:PHEndpoint)
OPTIONAL MATCH (comp:Computer) WHERE comp.name CONTAINS toUpper(ep.hostname)
RETURN ep.hostname AS Host, ep.os AS OS, comp.name AS ADComputer

# ─────────────────────────────────────────────────
# JIT ADMIN (MakeMeAdmin, CyberArk EPM, etc.)
# ─────────────────────────────────────────────────

## JIT admin tool → temporary admin
MATCH (u:PHUser)-[r1:PHCanRequestJIT]->(jit:PHJITAdminTool)-[r2:PHGrantsTempAdmin]->(t:PHPrivTarget)
RETURN *

## List JIT admin tools
MATCH (u:PHUser)-[r1:PHCanRequestJIT]->(jit:PHJITAdminTool)
RETURN *

# ─────────────────────────────────────────────────
# PRINT SPOOLER / PRINTNIGHTMARE
# ─────────────────────────────────────────────────

## Print Spooler exploitation → SYSTEM
MATCH (u:PHUser)-[r1:PHCanExploitSpooler]->(ps:PHPrintSpooler)-[r2:PHEscalatesTo]->(t:PHPrivTarget)
RETURN *

# ─────────────────────────────────────────────────
# WSUS HTTP (NON-SSL)
# ─────────────────────────────────────────────────

## WSUS HTTP MITM → SYSTEM
MATCH (u:PHUser)-[r1:PHCanExploitWSUS]->(ws:PHWSUSConfig)-[r2:PHEscalatesTo]->(t:PHPrivTarget)
RETURN *

# ─────────────────────────────────────────────────
# SCCM/MECM NAA CREDENTIALS
# ─────────────────────────────────────────────────

## SCCM NAA → credential pipeline → admin
MATCH (u:PHUser)-[r1:PHCanReadNAA]->(sccm:PHSCCMCredential)-[r2:PHContainsCreds]->(sccm)
RETURN *

## SCCM NAA → login → admin (full chain)
MATCH (u:PHUser)-[r1:PHCanReadNAA]->(sccm:PHSCCMCredential)-[r2:PHCanLoginAs]->(lu:PHLocalUser)-[r3:PHMemberOf]->(t:PHPrivTarget)
RETURN *

# ─────────────────────────────────────────────────
# COM OBJECT HIJACKING
# ─────────────────────────────────────────────────

## COM hijack → privileged execution
MATCH (u:PHUser)-[r1:PHCanHijackCOM]->(com:PHCOMHijack)-[r2:PHExecutesAs]->(t:PHPrivTarget)
RETURN *

## List hijackable COM objects
MATCH (u:PHUser)-[r1:PHCanHijackCOM]->(com:PHCOMHijack)
RETURN *

# ─────────────────────────────────────────────────
# NAMED PIPE PERMISSIONS
# ─────────────────────────────────────────────────

## Named pipe impersonation → SYSTEM (current user)
MATCH (u:PHUser)-[r1:PHCanImpersonatePipe]->(pipe:PHNamedPipe)-[r2:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## List accessible SYSTEM pipes (current user)
MATCH (u:PHUser)-[r1:PHCanImpersonatePipe]->(pipe:PHNamedPipe)
RETURN *

## Non-admin users who can write to a SYSTEM pipe (cross-user)
MATCH (lu:PHLocalUser)-[r1:PHCanWritePipe]->(pipe:PHNamedPipe)-[r2:PHRunsAs]->(t:PHPrivTarget)
WHERE lu.is_admin = false
RETURN *

## All writable pipes by any user (impersonation + write)
MATCH (u)-[r1:PHCanImpersonatePipe|PHCanWritePipe]->(pipe:PHNamedPipe)
RETURN *

## Pipe server processes serving vulnerable pipes
MATCH (svr:PHPipeServer)-[r1:PHServes]->(pipe:PHNamedPipe)<-[r2:PHCanWritePipe|PHCanImpersonatePipe]-(u)
RETURN *

# ─────────────────────────────────────────────────
# CACHED CREDENTIALS
# ─────────────────────────────────────────────────

## Cached credential sources
MATCH (u:PHUser)-[r1:PHHasCachedCreds]->(cc:PHCachedCreds)
RETURN *

## Cached creds with embedded passwords → login → admin
MATCH (u:PHUser)-[r1:PHHasCachedCreds]->(cc:PHCachedCreds)-[r2:PHCanLoginAs]->(lu:PHLocalUser)-[r3:PHMemberOf]->(t:PHPrivTarget)
RETURN *

# ─────────────────────────────────────────────────
# WMI EVENT SUBSCRIPTIONS
# ─────────────────────────────────────────────────

## WMI subscription → SYSTEM
MATCH (u:PHUser)-[r1:PHCanModifyWMI]->(wmi:PHWMISubscription)-[r2:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## List writable WMI consumers
MATCH (u:PHUser)-[r1:PHCanModifyWMI]->(wmi:PHWMISubscription)
RETURN *

# ─────────────────────────────────────────────────
# WEBCLIENT RELAY (NTLM RELAY TO LDAP)
# ─────────────────────────────────────────────────

## WebClient relay → SYSTEM
MATCH (u:PHUser)-[r1:PHCanRelayWebClient]->(wc:PHWebClientRelay)-[r2:PHEscalatesTo]->(t:PHPrivTarget)
RETURN *

## List WebClient relay opportunities
MATCH (u:PHUser)-[r1:PHCanRelayWebClient]->(wc:PHWebClientRelay)
RETURN *

# ─────────────────────────────────────────────────
# SERVICE RECOVERY ACTIONS
# ─────────────────────────────────────────────────

## Writable service recovery command → SYSTEM
MATCH (u:PHUser)-[r1:PHCanWriteRecoveryBin]->(s:PHService)-[r2:PHRunsAs]->(t:PHPrivTarget)
RETURN *

## List services with writable recovery binaries
MATCH (u:PHUser)-[r1:PHCanWriteRecoveryBin]->(s:PHService)
RETURN *

# ─────────────────────────────────────────────────
# SHADOW COPY FILES
# ─────────────────────────────────────────────────

## Shadow copy → sensitive files
MATCH (u:PHUser)-[r1:PHCanAccessShadowCopy]->(sc:PHShadowCopy)-[r2:PHContainsSensitiveFile]->(f:PHSensitiveFile)
RETURN *

## Shadow copy → SAM/SYSTEM → hash extraction → admin
MATCH (u:PHUser)-[r1:PHCanAccessShadowCopy]->(sc:PHShadowCopy)-[r2:PHContainsSensitiveFile]->(f:PHSensitiveFile)-[r3:PHCanExtractHashes]->(t:PHPrivTarget)
RETURN *

## List accessible shadow copies
MATCH (u:PHUser)-[r1:PHCanAccessShadowCopy]->(sc:PHShadowCopy)
RETURN *

# ─────────────────────────────────────────────────
# REGISTRY HIVE BACKUPS
# ─────────────────────────────────────────────────

## Readable hive backups (SAM/SECURITY/SYSTEM) → credential extraction
MATCH (u)-[r1:PHCanReadHiveBackup]->(h:PHRegistryHiveBackup)-[r2:PHContainsCredentials]->(t:PHPrivTarget)
RETURN *

## List accessible registry hive backups
MATCH (u)-[r1:PHCanReadHiveBackup]->(h:PHRegistryHiveBackup)
RETURN *

# ─────────────────────────────────────────────────
# RECYCLE BIN
# ─────────────────────────────────────────────────

## Recoverable sensitive files in recycle bin
MATCH (u)-[r1:PHCanRecover]->(f:PHRecycledFile)
RETURN *

# ─────────────────────────────────────────────────
# LINUX SHELLS (WSL/BASH)
# ─────────────────────────────────────────────────

## Available Linux shells (defense evasion surface)
MATCH (u)-[r1:PHCanExecute]->(s:PHLinuxShell)
RETURN *

# ─────────────────────────────────────────────────
# COMPLEX MULTI-HOP PATHS
# ─────────────────────────────────────────────────

## Any credential source → login → admin (unified)
MATCH p=(u:PHUser)-[*1..7]->(t:PHPrivTarget)
WHERE any(r IN relationships(p) WHERE type(r) IN ["PHCanLoginAs","PHCanLoginViaRunas"])
RETURN *

## Combined: all shortest paths to SYSTEM or Admin
MATCH p=shortestPath((u:PHUser)-[*1..8]->(t:PHPrivTarget))
RETURN *

## Cross-domain: PrivHound + BloodHound AD overlay (enhanced)
MATCH (adUser:User)-[:HasSession]->(comp:Computer)
MATCH (ep:PHEndpoint) WHERE comp.name CONTAINS toUpper(ep.hostname)
MATCH p2=(phu:PHUser)-[*1..6]->(target:PHPrivTarget)
RETURN adUser.name AS ADUser, target.account AS EscTarget, length(p2) AS Hops, p2

# ─────────────────────────────────────────────────
# CROSS-USER PRIVILEGE ESCALATION
# ─────────────────────────────────────────────────

## Cross-user: credential → discovered user → service → SYSTEM
MATCH p=(u:PHUser)-[*1..8]->(t:PHPrivTarget)
WHERE any(r IN relationships(p) WHERE type(r) = "PHCanLoginAs")
  AND any(r IN relationships(p) WHERE type(r) IN ["PHCanWriteServiceBinary","PHCanModifyService","PHCanChangeServiceConf","PHCanWriteService","PHCanHijackPath"])
RETURN *

## Discovered user privileges (edges with discovered_via property)
MATCH (lu:PHLocalUser)-[r]->(n)
WHERE r.discovered_via = "credential"
RETURN lu, type(r) AS EdgeType, n

## Cross-user: discovered user → writable task binary → SYSTEM
MATCH p=(u:PHUser)-[*1..8]->(t:PHPrivTarget)
WHERE any(r IN relationships(p) WHERE type(r) = "PHCanLoginAs")
  AND any(r IN relationships(p) WHERE type(r) = "PHCanWriteTaskBinary" AND r.discovered_via = "credential")
RETURN *

## Cross-user: discovered user → dangerous token privilege → SYSTEM
MATCH p=(u:PHUser)-[*1..8]->(t:PHPrivTarget)
WHERE any(r IN relationships(p) WHERE type(r) = "PHCanLoginAs")
  AND any(r IN relationships(p) WHERE type(r) = "PHHasPrivilege" AND r.discovered_via = "credential")
RETURN *

## Cross-user: discovered user → writable recovery binary → SYSTEM
MATCH p=(u:PHUser)-[*1..8]->(t:PHPrivTarget)
WHERE any(r IN relationships(p) WHERE type(r) = "PHCanLoginAs")
  AND any(r IN relationships(p) WHERE type(r) = "PHCanWriteRecoveryBin" AND r.discovered_via = "credential")
RETURN *

## Full multi-hop: any credential chain → any escalation
MATCH p=shortestPath((u:PHUser)-[*1..10]->(t:PHPrivTarget))
WHERE length(p) > 2
RETURN *

# ─────────────────────────────────────────────────
# SUMMARY & STATISTICS (Use Neo4j browser)
# ─────────────────────────────────────────────────

## Count findings by type
MATCH (u:PHUser)-[r]->(n)
WHERE type(r) STARTS WITH "PHCan" OR type(r) STARTS WITH "PHHas"
RETURN type(r) AS FindingType, count(*) AS Count
ORDER BY Count DESC

## All PrivHound node kinds
MATCH (n) WHERE any(k IN labels(n) WHERE k STARTS WITH "PH")
RETURN labels(n) AS Kind, count(*) AS Count
ORDER BY Count DESC

## All PrivHound edge types
MATCH ()-[r]->() WHERE type(r) STARTS WITH "PH"
RETURN type(r) AS EdgeType, count(*) AS Count
ORDER BY Count DESC
