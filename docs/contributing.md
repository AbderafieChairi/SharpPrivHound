# Contributing

## Adding a Collector

1. Add a class under `Collectors/`.
2. Implement `ICollector`.
3. Add the collector to `Program.cs`.
4. Use stable, descriptive relationship and node kinds.
5. Add bounded graph limits and structured diagnostics.

## Adding Documentation

Documentation is written in Markdown under `docs/`.

The local site is configured in `mkdocs.yml`.

```powershell
python -m pip install -r docs/requirements.txt
mkdocs serve
```

Build the static site:

```powershell
mkdocs build --strict
```
