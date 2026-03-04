# JAR Security Scanner Tools

This directory contains security scanning tools for JAR Security Scanner skill.

## Available Tools

### 1. dependency-check-wrapper.py (Real Tool)
**Purpose**: Wrapper for Dependency-Check CLI - checks project dependencies for published security vulnerabilities

**What it does**:
- Uses real Dependency-Check tool (version 12.2.0)
- Scans project dependencies for known vulnerabilities
- Matches against NVD (National Vulnerability Database)
- Reports CVEs with severity and remediation information

**Tool Location**: `D:\AI\jar-security-scanner\scripts\dependency-check-12.2.0-release`

**Example findings**:
- Log4Shell (CVE-2021-44228)
- Jackson Databind RCE (CVE-2017-7525)
- Commons Collections RCE (CVE-2015-7501)
- Other known vulnerable dependencies

## Tool Output Format

All tools output JSON in the following format:

```json
{
  "tool": "tool-name",
  "tool_version": "1.0.0",
  "scan_timestamp": "2025-02-25T17:56:00Z",
  "jar_file": "/path/to/jarfile.jar",
  "vulnerabilities": [
    {
      "tool": "tool-name",
      "severity": "HIGH|MEDIUM|LOW|CRITICAL",
      "cve": "CVE-YYYY-NNNN",
      "title": "Vulnerability title",
      "description": "Detailed description",
      "affected_component": "com.example.Component",
      "remediation": "How to fix the issue"
    }
  ]
}
```

## Usage

Each tool is invoked with a single argument - JAR file path:

```bash
python dependency-check-wrapper.py /path/to/jarfile.jar
```

## Integration with JAR Security Scanner

The JAR Security Scanner skill automatically:
1. Discovers all executable tools in `Skill/` directory
2. Runs each tool sequentially on each JAR file
3. Merges all vulnerability findings into a single result
4. Outputs consolidated results to `result.json`

## Adding New Tools

To add a new scanning tool:

1. Create a Python script in `scripts/` directory
2. Ensure it accepts a JAR file path as the first argument
3. Output results in the JSON format shown above
4. Copy the script to `Skill/` directory
5. Make it executable (on Unix): `chmod +x Skill/tool-name.py`

The JAR Security Scanner will automatically discover and use the new tool.

## Notes

- `dependency-check-wrapper.py` uses the real Dependency-Check tool
- Dependency-Check requires Java runtime to execute
- Tools can be written in any language (Python, Bash, etc.)
- Ensure tools return exit code 0 on success, non-zero on failure
