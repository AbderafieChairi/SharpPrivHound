# Catalog Maintenance

The patch/CVE collector uses `build_lists/windows_version_exploits.json.gz`.

The compact format is generated deterministically and should remain under 50 KB.

## Generate

```powershell
python build_lists/update_windows_version_defs.py `
  --output build_lists/windows_version_exploits.json.gz `
  --generated-date 20261215 `
  --max-output-bytes 50000
```

`--generated-date` accepts a pinned `YYYYMMDD` value.

## Validate

```powershell
python build_lists/validate_windows_version_defs.py `
  build_lists/windows_version_exploits.json.gz `
  --max-gzip-bytes 50000
```

CI runs the unit tests, validates the checked-in catalog, and generates and validates a temporary catalog.
