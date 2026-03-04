#!/usr/bin/env python3
"""
JAR Security Scanner
Scans JAR files for security vulnerabilities using tools from Skill directory.

Features:
- Third-party component detection with AI-based classification (MANDATORY)
- Skips open-source libraries (log4j, spring, commons, etc.)
- Runs multiple scanning tools sequentially
- Merges all findings into unified report
"""

import os
import sys
import json
import subprocess
import zipfile
import argparse
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple
import importlib.util

# Debug mode - set JAR_SCANNER_DEBUG=1 to enable
DEBUG_MODE = os.environ.get("JAR_SCANNER_DEBUG", "").lower() in ("1", "true", "yes")


def debug_log(message: str):
    """Print debug message if debug mode is enabled."""
    if DEBUG_MODE:
        print(f"[DEBUG] {message}", file=sys.stderr)


# Add scripts directory to Python path for imports
_script_dir = os.path.dirname(os.path.abspath(__file__))
if _script_dir not in sys.path:
    sys.path.insert(0, _script_dir)
debug_log(f"Added to Python path: {_script_dir}")


def _get_base_dir() -> str:
    """
    Get the base directory for data files.

    Priority:
    1. JAR_SCANNER_HOME environment variable
    2. Parent directory of scripts/ (when running from project)
    3. Same directory as this script (when running as skill)
    """
    # Check environment variable first
    env_home = os.environ.get("JAR_SCANNER_HOME")
    if env_home and os.path.isdir(env_home):
        return env_home

    # Check if we're in a scripts/ subdirectory
    if os.path.basename(_script_dir) == "scripts":
        parent_dir = os.path.dirname(_script_dir)
        # Check if parent has .env or is a project root
        if os.path.exists(os.path.join(parent_dir, ".env")) or \
           os.path.exists(os.path.join(parent_dir, "SKILL.md")):
            return parent_dir

    # Fallback: use script directory
    return _script_dir


# Base directory for all data files (always defined)
BASE_DIR = _get_base_dir()
debug_log(f"BASE_DIR: {BASE_DIR}")

# AI-based third-party classifier (MANDATORY)
THIRD_PARTY_CLASSIFIER_AVAILABLE = False
CLASSIFIER_ERROR = None
try:
    classifier_path = os.path.join(_script_dir, "third_party_classifier.py")
    debug_log(f"Looking for classifier at: {classifier_path}")

    if os.path.exists(classifier_path):
        # Try to import the classifier
        try:
            from third_party_classifier import (
                classify_jar,
                load_dynamic_patterns as _load_dynamic_patterns,
                BASE_DIR,
                CACHE_FILE,
                DYNAMIC_PATTERNS_FILE
            )
            THIRD_PARTY_CLASSIFIER_AVAILABLE = True
            debug_log(f"AI classifier loaded successfully")
            debug_log(f"  BASE_DIR: {BASE_DIR}")
            debug_log(f"  CACHE_FILE: {CACHE_FILE}")
            debug_log(f"  DYNAMIC_PATTERNS_FILE: {DYNAMIC_PATTERNS_FILE}")
        except ImportError as e:
            CLASSIFIER_ERROR = f"Import error: {e}"
            debug_log(f"Failed to import classifier: {e}")
    else:
        CLASSIFIER_ERROR = f"Classifier file not found: {classifier_path}"
        debug_log(f"Classifier file not found: {classifier_path}")
except Exception as e:
    CLASSIFIER_ERROR = f"Unexpected error: {e}"
    debug_log(f"Error loading classifier: {e}")

# Third-party library patterns to skip (hardcoded base patterns)
# Note: Removed generic naming conventions (*-all.jar, *-shaded.jar, *-with-dependencies.jar)
# to avoid false positives on custom applications with similar naming.
# Specific library patterns are learned dynamically via AI.
THIRD_PARTY_PATTERNS = []  # No hardcoded patterns - all learned dynamically via AI

# Known third-party vendors in manifests (hardcoded base vendors)
THIRD_PARTY_VENDORS = [
    "Oracle Corporation",
    "Eclipse Foundation",
    "JBoss",
    "Red Hat",
    "Pivotal",
    "VMware",
]


def load_dynamic_patterns() -> Dict[str, List[str]]:
    """Load dynamically generated third-party patterns from classifier."""
    global THIRD_PARTY_CLASSIFIER_AVAILABLE
    if THIRD_PARTY_CLASSIFIER_AVAILABLE:
        try:
            return _load_dynamic_patterns()
        except Exception as e:
            debug_log(f"Error loading dynamic patterns: {e}")
            return {"patterns": [], "vendors": []}
    return {"patterns": [], "vendors": []}


def get_all_third_party_patterns() -> List[str]:
    """Get all third-party patterns (hardcoded + dynamic)."""
    dynamic = load_dynamic_patterns()
    return THIRD_PARTY_PATTERNS + dynamic.get("patterns", [])


def get_all_third_party_vendors() -> List[str]:
    """Get all third-party vendors (hardcoded + dynamic)."""
    dynamic = load_dynamic_patterns()
    return THIRD_PARTY_VENDORS + dynamic.get("vendors", [])


def is_third_party_by_filename(jar_name: str) -> bool:
    """Check if JAR name matches third-party patterns."""
    import re

    jar_name_lower = jar_name.lower()
    for pattern in get_all_third_party_patterns():
        if re.match(pattern, jar_name_lower, re.IGNORECASE):
            return True
    return False


def parse_manifest(manifest_content: str) -> Dict[str, str]:
    """
    Parse MANIFEST.MF content into key-value pairs.

    Handles multi-line values (continued lines start with space).
    """
    manifest = {}
    current_key = None
    current_value = ""

    for line in manifest_content.split("\n"):
        if not line.strip():
            continue
        # Continuation line (starts with space)
        if line.startswith(" ") and current_key:
            current_value += line.strip()
        elif ":" in line:
            # Save previous key-value pair
            if current_key:
                manifest[current_key] = current_value.strip()
            # Start new key-value pair
            key, value = line.split(":", 1)
            current_key = key.strip()
            current_value = value.strip()

    # Save last key-value pair
    if current_key:
        manifest[current_key] = current_value.strip()

    return manifest


def is_third_party_by_manifest(jar_path: str) -> bool:
    """
    Check JAR manifest for third-party indicators.

    Only checks specific vendor-related fields to avoid false positives
    from Class-Path references and other non-vendor fields.

    Checked fields:
    - Implementation-Vendor
    - Bundle-Vendor
    - Implementation-Title (for known open-source project names)
    - Bundle-SymbolicName (for known open-source package prefixes)
    """
    try:
        with zipfile.ZipFile(jar_path, "r") as zf:
            manifest_path = "META-INF/MANIFEST.MF"
            if manifest_path not in zf.namelist():
                return False

            manifest_content = zf.read(manifest_path).decode("utf-8", errors="ignore")
            manifest = parse_manifest(manifest_content)

            vendors = get_all_third_party_vendors()

            # Check Implementation-Vendor field
            impl_vendor = manifest.get("Implementation-Vendor", "")
            if impl_vendor:
                for vendor in vendors:
                    if vendor.lower() in impl_vendor.lower():
                        return True

            # Check Bundle-Vendor field
            bundle_vendor = manifest.get("Bundle-Vendor", "")
            if bundle_vendor:
                for vendor in vendors:
                    if vendor.lower() in bundle_vendor.lower():
                        return True

            # Check Implementation-Title for known open-source project names
            impl_title = manifest.get("Implementation-Title", "")
            if impl_title:
                # Known open-source project name patterns
                open_source_patterns = [
                    "spring", "apache", "commons", "google", "guava",
                    "jackson", "log4j", "slf4j", "netty", "okhttp", "okio",
                    "hikaricp", "lombok", "fastjson", "gson", "kryo"
                ]
                impl_title_lower = impl_title.lower()
                if any(pattern in impl_title_lower for pattern in open_source_patterns):
                    return True

            # Check Bundle-SymbolicName for known open-source package prefixes
            bundle_symbol = manifest.get("Bundle-SymbolicName", "")
            if bundle_symbol:
                # Known open-source package prefixes
                open_source_prefixes = [
                    "org.springframework", "org.apache", "com.google",
                    "commons-", "org.jboss", "io.netty", "okhttp", "okio"
                ]
                bundle_symbol_lower = bundle_symbol.lower()
                if any(prefix in bundle_symbol_lower for prefix in open_source_prefixes):
                    return True

    except Exception as e:
        # If we can't read manifest, don't skip based on manifest
        pass

    return False


# Classification log for tracking how each JAR was classified
classification_log: List[Dict[str, Any]] = []

# Log file path (in skill main directory)
CLASSIFICATION_LOG_FILE = None


def get_log_file_path() -> str:
    """Get the classification log file path (always uses local BASE_DIR)."""
    global CLASSIFICATION_LOG_FILE
    if CLASSIFICATION_LOG_FILE is None:
        # Always use local BASE_DIR which is determined by get_base_dir()
        CLASSIFICATION_LOG_FILE = os.path.join(BASE_DIR, "classification.log")
        debug_log(f"Classification log file: {CLASSIFICATION_LOG_FILE}")
    return CLASSIFICATION_LOG_FILE


def log_classification(
    jar_name: str,
    is_third_party: bool,
    method: str,
    confidence: str = "high",
    details: Dict[str, Any] = None
):
    """
    Log classification result for a JAR file.

    Args:
        jar_name: Name of the JAR file
        is_third_party: Whether it's a third-party component
        method: Classification method used (filename_pattern, manifest_vendor, ai, fallback)
        confidence: Confidence level (high, medium, low)
        details: Additional details about the classification
    """
    timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    entry = {
        "jar_name": jar_name,
        "is_third_party": is_third_party,
        "method": method,
        "confidence": confidence,
        "details": details or {},
        "timestamp": timestamp
    }
    classification_log.append(entry)

    # Write to log file in append mode
    log_line = f"[{timestamp}] {jar_name} | {'THIRD_PARTY' if is_third_party else 'CUSTOM'} | method={method} | confidence={confidence}\n"
    try:
        log_file = get_log_file_path()
        with open(log_file, "a", encoding="utf-8") as f:
            f.write(log_line)
    except Exception as e:
        debug_log(f"Failed to write to log file: {e}")

    debug_log(f"Classification: {jar_name} -> {'third-party' if is_third_party else 'custom'} (method={method}, confidence={confidence})")


def get_classification_log() -> List[Dict[str, Any]]:
    """Get the classification log."""
    return classification_log


def clear_classification_log():
    """Clear the classification log."""
    classification_log.clear()


def is_third_party_jar(jar_path: str, verbose: bool = False) -> bool:
    """
    Determine if a JAR is a third-party component using hybrid approach.

    Detection priority (from fastest to slowest):
    1. Hardcoded filename patterns (O(1))
    2. Manifest inspection (O(1))
    3. AI-based classification (O(n), MANDATORY)

    Args:
        jar_path: Path to JAR file
        verbose: Print classification details

    Returns:
        True if third-party, False if custom code
    """
    jar_name = os.path.basename(jar_path)

    # 1. Check dynamic filename patterns (learned from AI)
    if is_third_party_by_filename(jar_name):
        log_classification(jar_name, True, "filename_pattern", "high",
                          {"source": "dynamic_patterns"})
        return True

    # 2. Check manifest vendor fields
    if is_third_party_by_manifest(jar_path):
        log_classification(jar_name, True, "manifest_vendor", "high",
                          {"source": "hardcoded_vendors"})
        return True

    # 3. AI-based classification (MANDATORY)
    if THIRD_PARTY_CLASSIFIER_AVAILABLE:
        try:
            # Use the already imported classify_jar function
            debug_log(f"Calling AI classifier for: {jar_name}")
            result = classify_jar(jar_path)

            if result.get("is_third_party"):
                confidence = result.get("confidence", "unknown")
                llm_details = result.get("details", {}).get("llm_details", {})

                # High confidence = skip, Medium = skip but verify, Low = scan (safe)
                if confidence in ["high", "medium"]:
                    log_classification(jar_name, True, "ai_classification", confidence,
                                      {
                                          "llm_votes": llm_details.get("yes_votes", 0),
                                          "total_llms": llm_details.get("total_llms", 0),
                                          "cached": result.get("cached", False)
                                      })
                    return True
                else:
                    # Low confidence - still scan
                    log_classification(jar_name, False, "ai_classification", confidence,
                                      {"reason": "low_confidence_ai_says_third_party"})
            else:
                # AI says custom code
                confidence = result.get("confidence", "unknown")
                log_classification(jar_name, False, "ai_classification", confidence,
                                  {"reason": "ai_says_custom"})
                return False  # Explicitly return False for custom code
        except Exception as e:
            debug_log(f"AI classification error: {e}")
            log_classification(jar_name, False, "ai_error", "low",
                              {"error": str(e)})
    else:
        debug_log(f"AI classifier not available: {CLASSIFIER_ERROR}")

    # 4. Default: scan (safe fallback)
    log_classification(jar_name, False, "fallback", "low",
                      {"reason": "no_matching_criteria"})
    return False


def find_jar_files(directory: str) -> List[str]:
    """Recursively find all JAR files in directory."""
    jar_files = []
    for root, dirs, files in os.walk(directory):
        for file in files:
            if file.endswith(".jar"):
                jar_files.append(os.path.join(root, file))
    return jar_files


def get_scanning_tools(skill_dir: str) -> List[str]:
    """Get list of executable scanning tools from Skill directory."""
    if not os.path.exists(skill_dir):
        return []

    tools = []
    skill_path = Path(skill_dir)

    # Cross-platform executable detection
    for item in skill_path.iterdir():
        if item.is_file():
            # Unix: check executable bit
            if os.access(item, os.X_OK):
                tools.append(str(item))
            # Python scripts
            elif item.suffix.lower() == ".py":
                tools.append(str(item))
            # Windows: check extensions
            elif item.suffix.lower() in [".exe", ".bat", ".cmd", ".ps1"]:
                tools.append(str(item))
            # Unix scripts
            elif item.suffix.lower() == ".sh":
                tools.append(str(item))

    return sorted(tools)


def run_scan_tool(
    tool_path: str, jar_path: str, verbose: bool = False
) -> Optional[List[Dict]]:
    """Execute a scanning tool and parse JSON output."""
    try:
        if verbose:
            print(f"  Running tool: {os.path.basename(tool_path)}")

        # Execute tool with JAR path as argument
        # On Windows, .py files need Python interpreter
        if tool_path.endswith('.py'):
            cmd = ['python', tool_path, jar_path]
        else:
            cmd = [tool_path, jar_path]
        
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=300,  # 5 minute timeout per tool
        )

        if result.returncode != 0:
            if verbose:
                print(f"    Tool failed with return code {result.returncode}")
                if result.stderr:
                    print(f"    Error: {result.stderr[:200]}")
            return None

        # Parse JSON output
        vulnerabilities = json.loads(result.stdout)

        # Ensure we have a list
        if isinstance(vulnerabilities, dict):
            # If tool returned a dict with a vulnerabilities key
            if "vulnerabilities" in vulnerabilities:
                vulnerabilities = vulnerabilities["vulnerabilities"]
            else:
                # Wrap single dict in list
                vulnerabilities = [vulnerabilities]

        if not isinstance(vulnerabilities, list):
            if verbose:
                print(f"    Unexpected output format, expected list")
            return None

        # Add tool name to each vulnerability
        tool_name = os.path.basename(tool_path)
        for vuln in vulnerabilities:
            if isinstance(vuln, dict):
                vuln["tool"] = tool_name

        if verbose:
            print(f"    Found {len(vulnerabilities)} vulnerabilities")

        return vulnerabilities

    except subprocess.TimeoutExpired:
        if verbose:
            print(f"    Tool timed out after 5 minutes")
        return None
    except json.JSONDecodeError as e:
        if verbose:
            print(f"    Failed to parse JSON: {e}")
        return None
    except Exception as e:
        if verbose:
            print(f"    Error running tool: {e}")
        return None


def scan_jar(jar_path: str, tools: List[str], verbose: bool = False) -> List[Dict]:
    """Scan a single JAR file with all tools."""
    all_vulnerabilities = []

    for tool in tools:
        vulnerabilities = run_scan_tool(tool, jar_path, verbose)
        if vulnerabilities:
            all_vulnerabilities.extend(vulnerabilities)

    return all_vulnerabilities


def generate_result(
    scan_directory: str,
    total_jars: int,
    jars_scanned: int,
    jars_skipped: int,
    results: List[Dict],
) -> Dict:
    """Generate the final result JSON structure."""
    return {
        "scan_timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "scan_directory": scan_directory,
        "total_jars_found": total_jars,
        "jars_scanned": jars_scanned,
        "jars_skipped": jars_skipped,
        "results": results,
    }


def generate_scan_summary(
    scan_directory: str,
    all_jars: List[Tuple[str, bool, int]],
) -> Dict:
    """
    Generate the scan_summary.json structure.

    Args:
        scan_directory: The directory that was scanned
        all_jars: List of tuples (file_name, is_open_source, vulnerability_count)

    Returns:
        Dictionary with scan summary structure
    """
    files = []
    total_vulns = 0
    open_source_count = 0
    custom_count = 0

    for file_name, is_open_source, vuln_count in all_jars:
        files.append({
            "file_name": file_name,
            "is_open_source": is_open_source,
            "vulnerability_count": vuln_count
        })
        if is_open_source:
            open_source_count += 1
        else:
            custom_count += 1
            total_vulns += vuln_count

    return {
        "scan_timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "scan_directory": scan_directory,
        "files": files,
        "summary": {
            "total_files": len(files),
            "open_source_files": open_source_count,
            "custom_files": custom_count,
            "total_vulnerabilities": total_vulns
        }
    }


def generate_classification_report(scan_directory: str) -> Dict:
    """
    Generate classification report showing how each JAR was classified.

    Returns:
        Dict with classification details for all processed JARs
    """
    # Group by method
    by_method = {}
    for entry in classification_log:
        method = entry["method"]
        if method not in by_method:
            by_method[method] = []
        by_method[method].append(entry)

    # Count by result
    third_party_count = sum(1 for e in classification_log if e["is_third_party"])
    custom_count = sum(1 for e in classification_log if not e["is_third_party"])

    return {
        "scan_timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "scan_directory": scan_directory,
        "summary": {
            "total_files": len(classification_log),
            "third_party_files": third_party_count,
            "custom_files": custom_count,
            "by_method": {method: len(entries) for method, entries in by_method.items()}
        },
        "classifications": classification_log
    }


def main():
    parser = argparse.ArgumentParser(description="JAR Security Scanner")
    parser.add_argument("path", help="Directory path or JAR file to scan")
    parser.add_argument(
        "--skill-dir",
        default="Skill",
        help="Directory containing scanning tools (default: Skill)",
    )
    parser.add_argument(
        "--output",
        default="result.json",
        help="Output JSON file (default: result.json)",
    )
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    args = parser.parse_args()

    # Show AI classifier status
    if THIRD_PARTY_CLASSIFIER_AVAILABLE:
        print("AI Classifier: ENABLED")
        if DEBUG_MODE:
            print(f"  Base directory: {BASE_DIR}")
    else:
        print(f"AI Classifier: DISABLED ({CLASSIFIER_ERROR})")

    # Discover JAR files
    if os.path.isfile(args.path) and args.path.endswith(".jar"):
        jar_files = [args.path]
        scan_directory = os.path.dirname(args.path)
    elif os.path.isdir(args.path):
        jar_files = find_jar_files(args.path)
        scan_directory = args.path
    else:
        print(
            f"Error: {args.path} is not a valid JAR file or directory", file=sys.stderr
        )
        sys.exit(1)

    if not jar_files:
        print("No JAR files found", file=sys.stderr)
        result = generate_result(args.path, 0, 0, 0, [])
        with open(args.output, "w") as f:
            json.dump(result, f, indent=2)
        sys.exit(0)

    # Get scanning tools
    tools = get_scanning_tools(args.skill_dir)
    if not tools:
        print(f"Warning: No scanning tools found in {args.skill_dir}", file=sys.stderr)
        print("Proceeding without tools - results will be empty", file=sys.stderr)

    # Filter and scan JARs
    results = []
    jars_skipped = 0
    all_jars_summary = []  # Track all JARs for scan_summary.json

    for jar_path in jar_files:
        jar_name = os.path.basename(jar_path)

        # Use enhanced third-party detection (AI MANDATORY)
        if is_third_party_jar(jar_path, verbose=args.verbose):
            jars_skipped += 1
            # Record skipped JAR (open-source, 0 vulnerabilities)
            all_jars_summary.append((jar_name, True, 0))
            continue

        vulnerabilities = scan_jar(jar_path, tools, args.verbose)

        # Record scanned JAR (custom, with vulnerability count)
        all_jars_summary.append((jar_name, False, len(vulnerabilities)))

        results.append(
            {
                "jar_file": jar_name,
                "file_path": jar_path,
                "vulnerabilities": vulnerabilities,
            }
        )

    jars_scanned = len(results)
    total_jars = len(jar_files)

    # Generate result
    result = generate_result(
        scan_directory, total_jars, jars_scanned, jars_skipped, results
    )

    # Generate scan_summary.json
    scan_summary = generate_scan_summary(scan_directory, all_jars_summary)
    summary_output = "scan_summary.json"

    # Write output
    with open(args.output, "w") as f:
        json.dump(result, f, indent=2)

    # Write scan_summary.json
    with open(summary_output, "w") as f:
        json.dump(scan_summary, f, indent=2)

    # Print summary
    print(f"\nScan complete!")
    print(f"Total JARs found: {total_jars}")
    print(f"JARs scanned: {jars_scanned}")
    print(f"JARs skipped (third-party): {jars_skipped}")

    # Count vulnerabilities by severity
    total_vulns = 0
    severity_counts = {}
    for jar_result in results:
        for vuln in jar_result["vulnerabilities"]:
            total_vulns += 1
            severity = vuln.get("severity", "UNKNOWN").upper()
            severity_counts[severity] = severity_counts.get(severity, 0) + 1

    print(f"Total vulnerabilities found: {total_vulns}")
    if severity_counts:
        print("Breakdown by severity:")
        for severity, count in sorted(severity_counts.items(), reverse=True):
            print(f"  {severity}: {count}")

    print(f"\nResults written to: {args.output}")
    print(f"Summary written to: scan_summary.json")

    # Print classification log location
    if classification_log:
        log_file = get_log_file_path()
        print(f"Classification log: {log_file}")
        print("\nClassification Methods Used:")
        method_counts = {}
        for entry in classification_log:
            method = entry["method"]
            method_counts[method] = method_counts.get(method, 0) + 1
        for method, count in sorted(method_counts.items(), key=lambda x: -x[1]):
            print(f"  {method}: {count} files")


if __name__ == "__main__":
    main()
