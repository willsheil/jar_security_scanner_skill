---
name: jar-opensource-identifier
description: JAR package open-source component identifier with AI-based heuristic classification. Uses multi-LLM voting mechanism to intelligently identify third-party open-source components vs custom application code. Dynamically learns third-party patterns and outputs classification results to classification_report.json. Use this skill whenever the user mentions JAR classification, open-source detection, identifying third-party libraries, or needs to classify JAR packages - even if they don't explicitly say "JAR identifier".
---

# JAR Open-Source Identifier

This skill identifies whether JAR packages are third-party open-source components or custom application code using AI-based classification.

## Architecture

```
jar-opensource-identifier/
├── SKILL.md                    # This file - skill instructions
├── scripts/
│   ├── jar_identifier.py       # Main identifier script
│   ├── llm_client.py           # Multi-LLM client with voting
│   └── third_party_classifier.py # AI-based component classification
├── .env                        # LLM configuration (optional, overrides hardcoded)
├── third_party_cache.json      # Classification cache (auto-generated)
├── third_party_patterns.json   # Learned patterns (auto-generated)
└── classification.log          # Classification log (auto-generated)
```

## What This Skill Does

1. **Identifies JAR files** in a specified path or from a provided list
2. **AI-powered third-party detection** - Uses multi-LLM voting mechanism with dynamic pattern learning
3. **Classifies each JAR** as either third-party open-source or custom application code
4. **Uses three-layer detection** - Dynamic patterns + manifest inspection + AI classification
5. **Outputs detailed classification report** to `classification_report.json`

## Prerequisites

- JAR files to classify must exist at the specified path
- **LLM configuration**: Hardcoded in `scripts/llm_client.py` by default, or via `.env` file (optional)

## How to Identify Third-Party Components (Three-Layer Detection)

Use the following three-layer mechanism to determine whether a JAR is a third-party open-source package (ordered from fastest to slowest):

### Layer 1: Dynamic Filename Patterns (Learned from AI)

Check if the JAR filename matches patterns in `third_party_patterns.json`:
- These patterns are learned and saved by AI during previous classifications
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
| `high` | All LLMs agree unanimously | Trust classification |
| `medium` | Majority of LLMs agree | Trust classification |
| `low` | Tie or no LLMs configured | Default to custom (safe fallback) |

#### Dynamic Pattern Learning
When AI confirms a JAR is a third-party component:
1. Extract component information (name, pattern, vendor)
2. Save the pattern to `third_party_patterns.json`
3. Future classifications can match directly without calling LLM again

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

**Decision Logic**: Third-party if ANY layer indicates the JAR is a third-party component. **Safe Fallback**: If classification fails, default to custom code.

## Classification Process

### Step 1: Discover JAR Files

If the user provides a **directory path**:
- Recursively find all `.jar` files in that directory

If the user provides a **list of JAR files**:
- Verify each file exists

### Step 2: Classify Each JAR

For each JAR file:
1. Check dynamic filename patterns (Layer 1)
2. Check manifest vendor fields (Layer 2)
3. If undetermined, use AI classification (Layer 3)
4. Record classification method, confidence, and details

### Step 3: Generate classification_report.json

Output format (JSON):

```json
{
  "scan_timestamp": "2025-02-25T17:25:39Z",
  "scan_directory": "/path/to/jars",
  "summary": {
    "total_files": 10,
    "third_party_files": 7,
    "custom_files": 3,
    "by_method": {
      "filename_pattern": 3,
      "manifest_vendor": 2,
      "ai_classification": 5
    }
  },
  "classifications": [
    {
      "jar_name": "myapp-core-1.0.0.jar",
      "is_third_party": false,
      "method": "ai_classification",
      "confidence": "high",
      "details": {
        "reason": "ai_says_custom"
      },
      "timestamp": "2025-02-25T17:25:39Z"
    },
    {
      "jar_name": "spring-context-5.3.20.jar",
      "is_third_party": true,
      "method": "filename_pattern",
      "confidence": "high",
      "details": {
        "source": "dynamic_patterns"
      },
      "timestamp": "2025-02-25T17:25:39Z"
    }
  ]
}
```

**Field descriptions**:
- `jar_name`: The name of the JAR file
- `is_third_party`: `true` if identified as third-party open-source, `false` if custom code
- `method`: How the classification was made (filename_pattern, manifest_vendor, ai_classification, fallback)
- `confidence`: Classification confidence (high, medium, low)
- `details`: Additional classification details

## Error Handling

- If AI classification fails: Default to custom code (safe fallback)
- If manifest cannot be read: Continue with other detection methods
- If no JAR files found: Report to user, create empty report

## Example Usage

**Scenario 1: Classify all JARs in a directory**
```
User: Identify open-source components in /opt/myapp/lib
```

**Scenario 2: Classify specific JARs**
```
User: Check if these JAR files are third-party: /path/to/app1.jar, /path/to/app2.jar
```

## Expected Output

- A `classification_report.json` file with detailed classification results
- `third_party_cache.json` - AI classification result cache
- `third_party_patterns.json` - Dynamically learned third-party patterns
- `classification.log` - Classification log file
- Summary statistics printed to console:
  - AI classifier status (enabled/disabled)
  - Total JARs found
  - Third-party JARs count
  - Custom JARs count
  - Classification method breakdown

## Output Files

| File | Description |
|------|-------------|
| `classification_report.json` | Detailed classification results for all JARs |
| `third_party_cache.json` | AI classification result cache (persisted) |
| `third_party_patterns.json` | Dynamically learned third-party patterns (persisted) |
| `classification.log` | Classification log for each JAR |

## Behavior Without LLMs

- Hardcoded configuration in `scripts/llm_client.py` is used by default
- If hardcoded config is empty and `.env` is missing, the identifier still works
- Only uses filename patterns and manifest inspection to identify third-party components
- Safe fallback: When uncertain, defaults to custom code

## Implementation Notes

When implementing this skill:
1. Use Python for the main script (preferred for JSON handling and LLM API calls)
2. Create helper functions for third-party detection (filename check + manifest check + AI classification)
3. Use `json` module for parsing and writing results
4. Make the script cross-platform compatible (Windows/Unix)
5. Add verbose mode option for debugging
6. Use standard library `urllib.request` for LLM API calls (no external dependencies)
7. Support multiple LLM configurations with voting mechanism
8. Implement classification caching and dynamic pattern learning

## Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `JAR_IDENTIFIER_HOME` | Base directory for data files (cache, patterns, logs) | Auto-detected |
| `JAR_IDENTIFIER_DEBUG` | Enable debug output (`1`, `true`, or `yes`) | Disabled |
| `LLM_BASE_URL` | LLM API base URL (overrides hardcoded) | From `HARDCODED_CONFIG` |
| `LLM_API_KEY` | LLM API key (overrides hardcoded) | From `HARDCODED_CONFIG` |
| `LLM_TIMEOUT` | Request timeout in seconds | `30` |

## Debug Mode

To enable debug output for troubleshooting:

```bash
# Linux/macOS
export JAR_IDENTIFIER_DEBUG=1
python scripts/jar_identifier.py /path/to/jars

# Windows
set JAR_IDENTIFIER_DEBUG=1
python scripts/jar_identifier.py /path/to/jars
```

Debug mode shows:
- Configuration loading process
- LLM client initialization
- Classification method used for each JAR
- File paths being accessed
