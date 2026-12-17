# SharpPrivHound

SharpPrivHound is a native C# Windows local privilege-escalation collector that exports findings as a BloodHound OpenGraph.

It combines separate checks into nodes and edges so multi-hop paths can be queried instead of reading an isolated list of findings.

<figure markdown>
  ![SharpPrivHound graph overview](assets/privesc2.png)
</figure>

## Highlights

- Native x64 Windows executable
- BloodHound OpenGraph JSON output
- Console and JSON output modes
- Module selection and module skipping
- Compact embedded Windows CVE catalog
- Single-executable distribution

## Disclaimer

SharpPrivHound is for authorized security testing, defensive research, and systems you own or are permitted to assess. Do not use it against systems without explicit authorization.
