---
name: jar-security-scanner
description: JAR package security scanning tool with AI-based heuristic classification. Uses multi-LLM voting mechanism to intelligently identify and skip third-party open-source components, focusing scans on custom application code. Dynamically learns third-party patterns and outputs merged vulnerabilities to result.json and file summary to scan_summary.json. Use this skill whenever the user mentions JAR scanning, security audit of JAR files, vulnerability scanning of Java archives, or needs to scan JAR packages for security issues - even if they don't explicitly say "JAR security scanner".
---

# JAR Security Scanner

This skill scans JAR packages for security vulnerabilities using multiple scanning tools with AI-based third-party component detection.

## Architecture

```
jar-security-scanner/
├── SKILL.md                    # This file - skill instructions
├── scripts/
│   ├── jar_scanner.py          # Main scanner orchestrator
│   ├── llm_client.py           # Multi-LLM client with voting (includes hardcoded config)
│   └── third_party_classifier.py # AI-based component classification
├── Skill/                       # Scanning tools directory
│   └── dependency-check-wrapper.py
├── .env                         # LLM configuration (optional, overrides hardcoded)
├── third_party_cache.json       # Classification cache (auto-generated)
├── third_party_patterns.json    # Learned patterns (auto-generated)
└── classification.log           # Classification log (auto-generated)
```

## What This Skill Does

1. **Scans JAR files** in a specified path or from a provided list
2. **AI-powered third-party detection** - Uses multi-LLM voting mechanism with dynamic pattern learning
3. **Skips third-party open-source components** - Identified via three-layer detection (dynamic patterns + manifest + AI)
4. **Runs scanning tools** sequentially from the `Skill/` directory
5. **Merges all findings** from all tools
6. **Outputs detailed results** to `result.json` in JSON format
7. **Outputs file summary** to `scan_summary.json` with all processed files, open-source status, and vulnerability counts

## Prerequisites

- JAR files to scan must exist at the specified path
- Scanning tools must be present in the `Skill/` directory
- Each tool must output results in JSON format
- **LLM configuration**: Hardcoded in `scripts/llm_client.py` by default, or via `.env` file (optional)

## How to Identify Third-Party Components (Three-Layer Detection)

Use the following three-layer mechanism to determine whether to skip third-party open-source packages (ordered from fastest to slowest):

### Layer 1: Dynamic Filename Patterns (Learned from AI)

Check if the JAR filename matches patterns in `third_party_patterns.json`:
- These patterns are learned and saved by AI during previous scans
- Examples: `spring-.*\.jar$`, `guava-.*\.jar$`, `hutool-.*\.jar$`
- **Note**: No hardcoded patterns are used to avoid false positives on custom applications

### Layer 2: Manifest Vendor Inspection

For each JAR file, check the `META-INF/MANIFEST.MF` file:
- Look for `Implementation-Vendor`, `Bundle-Vendor` fields
- Check if they match known vendors (Oracle, Eclipse, JBoss, Red Hat, Pivotal, VMware, etc.)
- Check `Implementation-Title` for known open-source project names (spring, apache, commons, google, etc.)
- Check `Bundle-SymbolicName` for known open-source package prefixes (org.springframework, org.apache, etc.)

### Layer 3: AI Heuristic Classification (Core Capability)

If the first two layers cannot determine the result, use LLM for intelligent classification:

#### Multi-LLM Voting Mechanism
- Multiple LLMs can be configured (hardcoded in `llm_client.py` or via `.env` file)
- Each LLM independently judges whether the JAR is a third-party open-source component
- **Majority vote determines** the final result

#### Confidence Levels
| Confidence | Condition | Behavior |
|------------|-----------|----------|
| `high` | All LLMs agree unanimously | Skip scanning |
| `medium` | Majority of LLMs agree | Skip scanning |
| `low` | Tie or no LLMs configured | Continue scanning (safe fallback) |

#### Dynamic Pattern Learning
When AI confirms a JAR is a third-party component:
1. Extract component information (name, pattern, vendor)
2. Save the pattern to `third_party_patterns.json`
3. Future scans can match directly without calling LLM again

#### LLM Configuration

**Option 1: Hardcoded Configuration (Recommended)**

Edit the `HARDCODED_CONFIG` section in `scripts/llm_client.py`:

```python
HARDCODED_CONFIG = {
    # Base URL for the LLM API (shared by all models)
    "base_url": "https://api.siliconflow.cn/v1",

    # API key for authentication (shared by all models)
    "api_key": "your-api-key-here",

    # List of model IDs to use for voting
    "model_ids": [
        "model-id-1",
        "model-id-2",
        "model-id-3",
    ],

    # Request timeout in seconds
    "timeout": 30,
}
```

**Option 2: .env File**

Create a `.env` file in the skill directory:

```bash
# Global BASE_URL (shared by all models)
LLM_BASE_URL=https://api.openai.com/v1

# Model configurations (supports multiple)
LLM_1_MODEL_ID=gpt-4o-mini
LLM_1_API_KEY=sk-xxx

LLM_2_MODEL_ID=claude-3-haiku-20240307
LLM_2_API_KEY=sk-ant-xxx
```

**Priority**: `.env` file > Hardcoded configuration

#### Caching Mechanism
- Classification results are cached in `third_party_cache.json`
- Avoids repeated LLM calls for the same file
- Classification log recorded in `classification.log`

**Decision Logic**: Skip scanning if ANY layer indicates the JAR is a third-party component. **Safe Fallback**: If AI classification fails, default to scanning.

## Scanning Process

### Step 1: Discover JAR Files

If the user provides a **directory path**:
- Recursively find all `.jar` files in that directory
- Filter out third-party components using the three-layer detection mechanism

If the user provides a **list of JAR files**:
- Verify each file exists
- Filter out third-party components

### Step 2: Identify Available Tools

List all executable files/scripts in the `Skill/` directory:
- On Unix: `find Skill/ -type f -executable`
- On Windows: Scan `Skill/` directory for `.exe`, `.bat`, `.cmd`, `.ps1`, `.sh` files
- Sort tools alphabetically for consistent ordering

### Step 3: Run Scans Sequentially

For each JAR file (that passed filtering):
1. Initialize an empty vulnerability list for this JAR
2. For each tool in the `Skill/` directory (in sorted order):
   - Execute the tool with the JAR file path as input
   - Capture the tool's JSON output
   - Parse the JSON and extract vulnerability information
   - Merge vulnerabilities into the JAR's vulnerability list
3. Store the merged results

### Step 4: Generate result.json

Output format (JSON):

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
          "description": "Detailed description of the vulnerability",
          "affected_component": "com.example.VulnerableClass",
          "remediation": "Upgrade to version X.Y.Z or apply patch"
        }
      ]
    }
  ]
}
```

**Important notes**:
- If a JAR has no vulnerabilities, include it with an empty `vulnerabilities` array
- Merge vulnerabilities from all tools into a single list per JAR
- Include the tool name that found each vulnerability for traceability
- Handle cases where tools fail or produce invalid JSON gracefully (log the error, continue)

### Step 5: Generate scan_summary.json

Generate a summary file `scan_summary.json` that records ALL processed JAR files with the following format:

```json
{
  "scan_timestamp": "2025-02-25T17:25:39Z",
  "scan_directory": "/path/to/jars",
  "files": [
    {
      "file_name": "myapp-core-1.0.0.jar",
      "is_open_source": false,
      "vulnerability_count": 3
    },
    {
      "file_name": "spring-context-5.3.20.jar",
      "is_open_source": true,
      "vulnerability_count": 0
    },
    {
      "file_name": "commons-lang3-3.12.0.jar",
      "is_open_source": true,
      "vulnerability_count": 0
    },
    {
      "file_name": "myapp-utils-2.1.0.jar",
      "is_open_source": false,
      "vulnerability_count": 0
    }
  ],
  "summary": {
    "total_files": 4,
    "open_source_files": 2,
    "custom_files": 2,
    "total_vulnerabilities": 3
  }
}
```

**Field descriptions**:
- `file_name`: The name of the JAR file (not the full path)
- `is_open_source`: `true` if the file was identified as a third-party open-source component, `false` otherwise
- `vulnerability_count`: Number of vulnerabilities found. Always `0` for open-source components (since they are skipped)

**Important notes**:
- This file must include ALL JAR files found during discovery, both scanned and skipped
- Open-source components always have `vulnerability_count: 0` because they are not scanned
- Non-open-source components show the actual vulnerability count from scanning tools

## Error Handling

- If a tool fails to execute: Log the error, continue with next tool
- If a tool produces invalid JSON: Log the error, continue with next tool
- If `Skill/` directory doesn't exist: Report error to user, exit
- If no JAR files found after filtering: Report to user, create empty result.json with `jars_scanned: 0`

## Example Usage

**Scenario 1: Scan a directory**
```
User: Scan all JARs in /opt/myapp/lib for security vulnerabilities
```

**Scenario 2: Scan specific JARs**
```
User: Scan these JAR files: /path/to/app1.jar, /path/to/app2.jar
```

**Scenario 3: Custom tool directory**
```
User: Use tools in /custom/tools to scan JARs in /myapp/jars
```

## Expected Output

- A `result.json` file in the current working directory with detailed vulnerability findings
- A `scan_summary.json` file in the current working directory with summary of all processed files
- `third_party_cache.json` - AI classification result cache
- `third_party_patterns.json` - Dynamically learned third-party patterns
- `classification.log` - Classification log file
- Summary statistics printed to console:
  - AI classifier status (enabled/disabled)
  - Total JARs found
  - JARs scanned (non-third-party)
  - JARs skipped (third-party)
  - Total vulnerabilities found
  - Breakdown by severity (CRITICAL, HIGH, MEDIUM, LOW)
  - Classification method statistics

## Output Files

| File | Description |
|------|-------------|
| `result.json` | Detailed vulnerability findings |
| `scan_summary.json` | Summary of all processed files with open-source status |
| `third_party_cache.json` | AI classification result cache (persisted) |
| `third_party_patterns.json` | Dynamically learned third-party patterns (persisted) |
| `classification.log` | Classification log for each JAR |

## Behavior Without LLMs

- Hardcoded configuration in `scripts/llm_client.py` is used by default
- If hardcoded config is empty and `.env` is missing, the scanner still works
- Only uses filename patterns and manifest inspection to identify third-party components
- Safe fallback: When uncertain, defaults to scanning

## Implementation Notes

When implementing this skill:
1. Use Python for the main script (preferred for JSON handling and LLM API calls)
2. Create helper functions for third-party detection (filename check + manifest check + AI classification)
3. Use `subprocess` or `os.system` to execute scanning tools
4. Use `json` module for parsing and writing results
5. Make the script cross-platform compatible (Windows/Unix)
6. Add verbose mode option for debugging
7. Use standard library `urllib.request` for LLM API calls (no external dependencies)
8. Support multiple LLM configurations with voting mechanism
9. Implement classification caching and dynamic pattern learning

## Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `JAR_SCANNER_HOME` | Base directory for data files (cache, patterns, logs) | Auto-detected |
| `JAR_SCANNER_DEBUG` | Enable debug output (`1`, `true`, or `yes`) | Disabled |
| `LLM_BASE_URL` | LLM API base URL (overrides hardcoded) | From `HARDCODED_CONFIG` |
| `LLM_API_KEY` | LLM API key (overrides hardcoded) | From `HARDCODED_CONFIG` |
| `LLM_TIMEOUT` | Request timeout in seconds | `30` |

## Debug Mode

To enable debug output for troubleshooting:

```bash
# Linux/macOS
export JAR_SCANNER_DEBUG=1
python scripts/jar_scanner.py /path/to/jars

# Windows
set JAR_SCANNER_DEBUG=1
python scripts/jar_scanner.py /path/to/jars
```

Debug mode shows:
- Configuration loading process
- LLM client initialization
- Classification method used for each JAR
- File paths being accessed
