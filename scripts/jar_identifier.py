#!/usr/bin/env python3
"""
JAR Open-Source Identifier
Identifies JAR files as third-party open-source components or custom application code.

Features:
- Third-party component detection with AI-based classification
- Three-layer detection: dynamic patterns + manifest inspection + AI
- Dynamic pattern learning from AI classifications
- Outputs detailed classification report
"""

import os
import sys
import json
import zipfile
import argparse
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any, Optional

# Debug mode - set JAR_IDENTIFIER_DEBUG=1 to enable
DEBUG_MODE = os.environ.get("JAR_IDENTIFIER_DEBUG", "").lower() in ("1", "true", "yes")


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
    1. JAR_IDENTIFIER_HOME environment variable
    2. Parent directory of scripts/ (when running from project)
    3. Same directory as this script (when running as skill)
    """
    # Check environment variable first
    env_home = os.environ.get("JAR_IDENTIFIER_HOME")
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

# AI-based third-party classifier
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
# Note: No hardcoded patterns - all learned dynamically via AI
THIRD_PARTY_PATTERNS = []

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


def classify_jar_file(jar_path: str, verbose: bool = False) -> Dict[str, Any]:
    """
    Classify a JAR file as third-party or custom code.

    Detection priority (from fastest to slowest):
    1. Dynamic filename patterns (learned from AI)
    2. Manifest inspection
    3. AI-based classification

    Args:
        jar_path: Path to JAR file
        verbose: Print classification details

    Returns:
        Dict with classification result
    """
    jar_name = os.path.basename(jar_path)

    # 1. Check dynamic filename patterns (learned from AI)
    if is_third_party_by_filename(jar_name):
        log_classification(jar_name, True, "filename_pattern", "high",
                          {"source": "dynamic_patterns"})
        return {
            "jar_name": jar_name,
            "is_third_party": True,
            "method": "filename_pattern",
            "confidence": "high"
        }

    # 2. Check manifest vendor fields
    if is_third_party_by_manifest(jar_path):
        log_classification(jar_name, True, "manifest_vendor", "high",
                          {"source": "hardcoded_vendors"})
        return {
            "jar_name": jar_name,
            "is_third_party": True,
            "method": "manifest_vendor",
            "confidence": "high"
        }

    # 3. AI-based classification
    if THIRD_PARTY_CLASSIFIER_AVAILABLE:
        try:
            debug_log(f"Calling AI classifier for: {jar_name}")
            result = classify_jar(jar_path)

            is_third_party = result.get("is_third_party", False)
            confidence = result.get("confidence", "low")
            llm_details = result.get("details", {}).get("llm_details", {})

            if is_third_party:
                if confidence in ["high", "medium"]:
                    log_classification(jar_name, True, "ai_classification", confidence,
                                      {
                                          "llm_votes": llm_details.get("yes_votes", 0),
                                          "total_llms": llm_details.get("total_llms", 0),
                                          "cached": result.get("cached", False)
                                      })
                    return {
                        "jar_name": jar_name,
                        "is_third_party": True,
                        "method": "ai_classification",
                        "confidence": confidence,
                        "details": result.get("details", {})
                    }
                else:
                    # Low confidence - default to custom
                    log_classification(jar_name, False, "ai_classification", confidence,
                                      {"reason": "low_confidence_ai_says_third_party"})
                    return {
                        "jar_name": jar_name,
                        "is_third_party": False,
                        "method": "ai_classification",
                        "confidence": confidence,
                        "details": {"reason": "low_confidence_default_to_custom"}
                    }
            else:
                # AI says custom code
                log_classification(jar_name, False, "ai_classification", confidence,
                                  {"reason": "ai_says_custom"})
                return {
                    "jar_name": jar_name,
                    "is_third_party": False,
                    "method": "ai_classification",
                    "confidence": confidence,
                    "details": result.get("details", {})
                }
        except Exception as e:
            debug_log(f"AI classification error: {e}")
            log_classification(jar_name, False, "ai_error", "low",
                              {"error": str(e)})
    else:
        debug_log(f"AI classifier not available: {CLASSIFIER_ERROR}")

    # 4. Default: custom code (safe fallback)
    log_classification(jar_name, False, "fallback", "low",
                      {"reason": "no_matching_criteria"})
    return {
        "jar_name": jar_name,
        "is_third_party": False,
        "method": "fallback",
        "confidence": "low"
    }


def find_jar_files(directory: str) -> List[str]:
    """Recursively find all JAR files in directory."""
    jar_files = []
    for root, dirs, files in os.walk(directory):
        for file in files:
            if file.endswith(".jar"):
                jar_files.append(os.path.join(root, file))
    return jar_files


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
    parser = argparse.ArgumentParser(description="JAR Open-Source Identifier")
    parser.add_argument("path", help="Directory path or JAR file to classify")
    parser.add_argument(
        "--output",
        default="classification_report.json",
        help="Output JSON file (default: classification_report.json)",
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
        report = generate_classification_report(args.path)
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        sys.exit(0)

    # Classify JARs
    results = []
    for jar_path in jar_files:
        jar_name = os.path.basename(jar_path)
        if args.verbose:
            print(f"Classifying: {jar_name}")

        result = classify_jar_file(jar_path, verbose=args.verbose)
        results.append(result)

        if args.verbose:
            status = "THIRD-PARTY" if result["is_third_party"] else "CUSTOM"
            print(f"  Result: {status} (method={result['method']}, confidence={result['confidence']})")

    # Generate report
    report = generate_classification_report(scan_directory)

    # Write output
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    # Print summary
    total_jars = len(jar_files)
    third_party_count = sum(1 for r in results if r["is_third_party"])
    custom_count = total_jars - third_party_count

    print(f"\nClassification complete!")
    print(f"Total JARs found: {total_jars}")
    print(f"Third-party (open-source): {third_party_count}")
    print(f"Custom (application code): {custom_count}")

    # Print method breakdown
    print("\nClassification Methods Used:")
    method_counts = {}
    for entry in classification_log:
        method = entry["method"]
        method_counts[method] = method_counts.get(method, 0) + 1
    for method, count in sorted(method_counts.items(), key=lambda x: -x[1]):
        print(f"  {method}: {count} files")

    print(f"\nReport written to: {args.output}")

    # Print log file location
    if classification_log:
        log_file = get_log_file_path()
        print(f"Classification log: {log_file}")


if __name__ == "__main__":
    main()
