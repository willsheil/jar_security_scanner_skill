# JAR Security Scanner - Refactoring Summary

## Overview
The JAR Security Scanner has been refactored to support AI-based third-party component detection with multiple LLMs and dynamic pattern learning.

## Changes Made

### 1. Created `.env.example` File
**Location**: `.env.example`

Configuration template for LLM settings:
- **Global BASE_URL**: Shared by all models (single API endpoint)
- Supports multiple LLMs (LLM_1, LLM_2, etc.) - each only needs MODEL_ID
- Each LLM optionally has its own `API_KEY`
- Global `LLM_API_KEY` can be used as fallback
- Optional `LLM_TIMEOUT` setting (default: 30 seconds)

**Example Configuration**:
```bash
# Global BASE_URL (shared by all models)
LLM_BASE_URL=https://api.openai.com/v1

# Model configurations (share the BASE_URL above)
LLM_1_MODEL_ID=gpt-4o-mini
LLM_1_API_KEY=sk-xxx

LLM_2_MODEL_ID=claude-3-haiku-20240307
LLM_2_API_KEY=sk-ant-xxx

LLM_3_MODEL_ID=deepseek-chat
LLM_3_API_KEY=sk-xxx
```
### 2. Created `llm_client.py` Module
**Location**: `scripts/llm_client.py`

Features:
- **Multi-LLLLM Support**: Configure multiple LLMs for voting
- **Voting Mechanism**: Majority vote determines if a JAR is third-party
- **Confidence Levels**:
  - `high`: Unanimous agreement
  - `medium`: Majority agreement
  - `low`: No LLMs configured or tie
- **Pattern Extraction**: Extracts component info (name, pattern, vendor) when third-party is detected
- **Automatic Fallback**: If LLMs fail, uses simple filename pattern extraction

**Key Functions**:
- `get_llm_client()`: Singleton instance for LLM client
- `ask_is_third_party(jar_filename)`: Returns (is_third_party, confidence, details)
- `extract_third_party_info(jar_filename)`: Returns component metadata

### 3. Refactored `third_party_classifier.py`
**Location**: `scripts/third_party_classifier.py`

Changes:
- **Simplified Classification**: Now only uses JAR filename for LLM queries (not full metadata)
- **LLM Integration**: Uses `llm_client.py` for classification
- **Dynamic Pattern Storage**: Saves patterns to `third_party_patterns.json`
- **Automatic Pattern Learning**: When LLM identifies a third-party component, extracts and saves pattern

**Key Functions**:
- `classify_jar(jar_path)`: Main classification function
- `load_dynamic_patterns()`: Loads saved patterns
- `add_dynamic_pattern(pattern, vendor)`: Adds new pattern to storage
- `get_new_patterns_to_add(cache)`: Extracts all suggested patterns

### 4. Updated `jar_scanner.py`
**Location**: `scripts/jar_scanner.py`

Changes:
- **Removed Generic Hardcoded Patterns**: Removed generic naming conventions to avoid false positives
  - ~~`*-all.jar$`~~ - Removed (could match custom fat JARs)
  - ~~`*-shaded.jar$`~~ - Removed (could match custom shaded JARs)
  - ~~`*-with-dependencies.jar$`~~ - Removed (could match custom JARs with dependencies)
- **No Hardcoded Filename Patterns**: All patterns are learned dynamically via AI
- **Reduced Hardcoded Vendors**: Only keeps base vendors (Oracle, Eclipse, JBoss, etc.)
- **Dynamic Pattern Loading**: Loads patterns from `third_party_patterns.json`
- **Combined Pattern Matching**: Uses only dynamic patterns (no hardcoded filename patterns)

**Key Functions**:
- `get_all_third_party_patterns()`: Returns dynamic patterns only
- `get_all_third_party_vendors()`: Returns hardcoded + dynamic vendors
- `is_third_party_by_filename()`: Checks against dynamic patterns only
- `is_third_party_by_manifest()`: Checks against all vendors

**Rationale for Removing Generic Patterns****:
Custom applications may use similar naming conventions (e.g., `myapp-all.jar`, `company-app-shaded.jar`). Hardcoded patterns would cause false positives, skipping security scans on custom code. All specific library patterns are now learned dynamically via AI, which provides more accurate classification.

### 5. Created Test Script
**Location**: `test_refactoring.py`

Tests:
1. **LLM Client**: Initialization and configuration loading
2. **Third-party Classifier**: Cache and dynamic pattern operations
3. **JAR Scanner**: Import and pattern loading
4. **Sample JAR Classification**: Tests with actual JAR file (if LLMs configured)

**Run Tests**:
```bash
python test_refactoring.py
```

## How It Works

### Detection Flow (Three-Layer Mechanism)

1. **Layer 1: Dynamic Filename Patterns** (Fastest)
   - Checks against patterns learned from AI in `third_party_patterns.json`
   - No hardcoded patterns to avoid false positives on custom applications
   - If match → Skip JAR

2. **Layer 2: Manifest Vendor Inspection** (Fast)
   - Checks JAR manifest for base vendors: Oracle, Eclipse, JBoss, Red Hat, Pivotal, VMware
   - Plus dynamic vendors learned from AI
   - If match → Skip JAR

3. **Layer 3: AI-Based Classification** (Slower, but comprehensive)
   - Extracts JAR filename
   - Asks configured LLM(s): "Is [filename] an open-source component?"
   - Uses voting mechanism for decision
   - If "yes" with high/medium confidence:
     - Extracts component info (name, pattern, vendor)
     - Saves pattern to `third_party_patterns.json`
     - Skips JAR
   - If "no" or low confidence → Scans JAR

### Dynamic Pattern Learning

When AI identifies a third-party component:
1. LLM extracts component metadata:
   ```json
   {
     "name": "spring-core",
     "pattern": "spring-.*\\.jar$",
     "vendor": "Spring",
     "is_third_party": true
   }
   ```
2. Pattern is saved to `third_party_patterns.json`
3. Future scans use this pattern for fast matching (Layer 1)

## Benefits

1. **Avoids False Positives**: Removed generic patterns that could match custom applications
2. **Automatic Learning**: System learns new third-party components as it encounters them
3. **Voting Mechanism**: Multiple LLMs improve accuracy through consensus
4. **Progressive Performance**: First scan is slower (LLM calls), subsequent scans are faster (pattern cache)
5. **Flexible LLM Support**: Works with any OpenAI-compatible API (OpenAI, Anthropic, DeepSeek, etc.)
6. **No Manual Pattern Maintenance**: All specific library patterns are learned automatically

## Usage

### Step 1: Configure LLMs
Copy `.env.example` to `.env` and add your LLM configurations:

```bash
cp .env.example .env
# Edit .env with your API keys and endpoints
```

### Step 2: Run Scanner
```bash
python scripts/jar_scanner.py /path/to/jars --verbose
```

### Step 3: Review Results
- `result.json`: Scan results
- `third_party_cache.json`: Classification cache
- `third_party_patterns.json`: Dynamically learned patterns

## Files Created/Modified

### New Files:
- `.env.example` - LLM configuration template
- `scripts/llm_client.py` - LLM client with voting
- `test_refactoring.py` - Test script

### Modified Files:
- `scripts/third_party_classifier.py` - Simplified and integrated with LLM client
- `scripts/jar_scanner.py` - Removed hardcoded generic patterns, uses dynamic patterns only

### Generated Files (Runtime):
- `third_party_patterns.json` - Dynamically learned patterns
- `third_party_cache.json` - Classification cache (existing)

## Testing

All tests passed:
- ✓ LLM Client
- ✓ Third-party Classifier
- ✓ JAR Scanner

To test with real LLMs:
1. Create `.env` file with LLM configurations
2. Run `python test_refactoring.py`

## Notes

- **Backward Compatible**: Works without LLMs configured (falls back to manifest inspection only)
- **Safe Fallback**: If LLMs fail, defaults to scanning (not skipping)
- **Cache Persistence**: Classifications and patterns persist across runs
- **No External Dependencies**: Uses only Python standard library (urllib for HTTP)
- **Reduced False Positives**: Removed generic patterns that could match custom applications
