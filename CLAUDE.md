# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

JAR Security Scanner is a tool for scanning JAR packages for security vulnerabilities. It uses AI-based classification to automatically skip third-party open-source components and focus scanning on custom application code.

## Commands

### Run Scanner
```bash
# Scan a directory of JARs
python scripts/jar_scanner.py /path/to/jars

# Scan a single JAR file
python scripts/jar_scanner.py /path/to/myapp.jar

# Verbose output
python scripts/jar_scanner.py /path/to/jars --verbose

# Custom tool directory
python scripts/jar_scanner.py /path/to/jars --skill-dir /custom/tools
```

### Test Individual Components
```bash
# Test LLM classification
python scripts/llm_client.py spring-core-5.3.20.jar

# Test third-party classifier on a JAR
python scripts/third_party_classifier.py /path/to/jar.jar

# Run a single scanning tool
python Skill/dependency-check-wrapper.py /path/to/jar.jar
```

## Architecture

### Core Components

```
jar-security-scanner/
├── scripts/
│   ├── jar_scanner.py           # Main scanner orchestrator
│   ├── llm_client.py            # Multi-LLM client with voting
│   ├── third_party_classifier.py # AI-based component classification
│   └── dependency-check-wrapper.py # Dependency-Check integration
├── Skill/                        # Scanning tools directory
│   └── dependency-check-wrapper.py
├── scripts/dependency-check-12.2.0-release/  # Dependency-Check CLI
└── .env                          # LLM configuration
```

### Detection Flow (Three-Layer Mechanism)

1. **Dynamic Filename Patterns** - Checks against patterns learned from AI in `third_party_patterns.json`
2. **Manifest Vendor Inspection** - Checks JAR manifest for known vendors (Oracle, Eclipse, JBoss, etc.)
3. **AI-Based Classification** - Queries configured LLM(s) with voting mechanism

When AI identifies a third-party component, it extracts the pattern and saves it for future fast matching.

### Output Files

- `result.json` - Detailed vulnerability findings per JAR
- `scan_summary.json` - Summary of all processed files with open-source status
- `third_party_cache.json` - Classification cache (persisted)
- `third_party_patterns.json` - Dynamically learned patterns (persisted)

## LLM Configuration

Configure LLMs in `.env` file:

```bash
# Global BASE_URL (shared by all models)
LLM_BASE_URL=https://api.openai.com/v1

# Model configurations
LLM_1_MODEL_ID=gpt-4o-mini
LLM_1_API_KEY=sk-xxx

LLM_2_MODEL_ID=claude-3-haiku-20240307
LLM_2_API_KEY=sk-ant-xxx
```

The scanner uses a voting mechanism - majority vote determines if a JAR is third-party. Confidence levels:
- `high`: Unanimous agreement
- `medium`: Majority agreement
- `low`: No LLMs configured or tie

## Adding New Scanning Tools

1. Create a Python script in `Skill/` directory
2. Script must accept JAR file path as first argument
3. Output JSON with `vulnerabilities` array
4. Each vulnerability should have: `severity`, `cve`, `title`, `description`, `affected_component`, `remediation`

The scanner automatically discovers and runs all tools in `Skill/` directory.

## Key Implementation Notes

- No hardcoded filename patterns for third-party detection - all patterns learned dynamically via AI to avoid false positives on custom applications
- Safe fallback: If AI classification fails, defaults to scanning (not skipping)
- Works without LLMs configured (falls back to manifest inspection only)
- Uses only Python standard library - no external dependencies
- Cross-platform compatible (Windows/Unix)

## Tool Requirements

- Python 3.6+
- Java runtime (required for Dependency-Check tool)
- LLM API access (optional, for AI-based classification)
