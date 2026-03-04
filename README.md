# JAR Security Scanner

A skill for scanning JAR packages for security vulnerabilities using multiple scanning tools.

## Features

- Scans JAR files in specified paths or from a provided list
- Automatically skips third-party open-source components (detected by filename patterns and manifest metadata)
- Runs multiple scanning tools sequentially from `Skill/` directory
- Merges all findings from all tools
- Outputs results to `result.json` in JSON format

## Usage

### Scan a directory
```bash
python scripts/jar_scanner.py /path/to/jars
```

### Scan specific JAR file
```bash
python scripts/jar_scanner.py /path/to/myapp.jar
```

### Specify custom tool directory
```bash
python scripts/jar_scanner.py /path/to/jars --skill-dir /custom/tools
```

### Verbose output
```bash
python scripts/jar_scanner.py /path/to/jars --verbose
```

## Available Scanning Tools

The skill includes security scanning tools in `Skill/` directory:

| Tool | Purpose | What It Detects |
|------|---------|------------------|
| `dependency-check-wrapper.py` | Real Dependency-Check CLI | Known vulnerable dependencies, CVEs from NVD |
| `spotbugs-wrapper.py` | Spotbugs with FindSecBugs plugin | Security coding vulnerabilities in bytecode (SQL injection, XSS, deserialization, weak crypto) |
|------|---------|------------------|
| `dependency-check-wrapper.py` | Real Dependency-Check CLI | Known vulnerable dependencies, CVEs from NVD |

See `scripts/TOOLS.md` for detailed information about each tool.

## Third-Party Detection

The scanner skips JARs identified as third-party using two methods:

1. **Filename patterns**: Matches common open-source library naming conventions
2. **Manifest inspection**: Checks `META-INF/MANIFEST.MF` for vendor information

A JAR is skipped if **either** method indicates it's' a third-party component.

## Result Format

```json
{
  "scan_timestamp": "2025-02-25T17:25:39Z",
  "scan_directory": "/path/to/jars",
  "total_jars_found": 10,
  "jars_scanned": 5,
  "jars_skipped": 5,
  "results": [
    {
      "jar_file": "myapp.jar",
      "file_path": "/path/to/myapp.jar",
      "vulnerabilities": [
        {
          "tool": "tool-name",
          "severity": "HIGH",
          "cve": "CVE-2024-1234",
          "title": "Deserialization vulnerability",
          "description": "Detailed description",
          "affected_component": "com.example.VulnerableClass",
          "remediation": "Upgrade to version X.Y.Z"
        }
      ]
    }
  ]
}
```

## Tool Requirements

Scanning tools must:
- Be located in `Skill/` directory (or custom directory via `--skill-dir`)
- Be executable files
- Accept a JAR file path as a command-line argument
- Output results in JSON format
- Return 0 on success, non-zero on failure

## Requirements

- Python 3.6+
- Standard library only (no external dependencies)
- Java runtime (required for Dependency-Check tool)

## License

MIT
