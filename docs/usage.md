# Command-Line Usage

```text
SharpPriv.exe [-L] [-M module1,module2]
              [-f console|json] [-o filename.json]
```

## Options

| Option | Description |
|---|---|
| `-L`, `--list` | List available collectors |
| `-M`, `--modules` | Run a comma-separated list of collectors |
| `-f`, `--format` | Use `console` or `json`; default is `json` |
| `-o`, `--output` | Set the JSON output filename |
| `-NoCredTest` | Skip credential validation and cross-user credential checks |
| `-SkipChecks` | Skip a comma-separated list of collectors |
| `-h`, `--help` | Display command-line help |
| `-OutputFormat Zip` | Zip the JSON output |

## Examples

```powershell
.\SharpPriv.exe -f json -o privesc.json
.\SharpPriv.exe -M Services,TokenPrivileges
.\SharpPriv.exe -SkipChecks "ScheduledTasks","Registry"
.\SharpPriv.exe -NoCredTest -o safe-output.json
```
