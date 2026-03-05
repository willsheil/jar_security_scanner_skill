#!/usr/bin/env python3
"""
AI-based third-party classifier for JAR Security Scanner
Uses LLM to classify JAR files as third-party or custom code
"""

import json
import os
import sys
import zipfile
import re
from typing import Dict, List, Optional, Tuple
from datetime import datetime, timezone


def get_base_dir() -> str:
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

    # Get script directory
    script_dir = os.path.dirname(os.path.abspath(__file__))

    # Check if we're in a scripts/ subdirectory
    if os.path.basename(script_dir) == "scripts":
        parent_dir = os.path.dirname(script_dir)
        # Check if parent has .env or is a project root
        if os.path.exists(os.path.join(parent_dir, ".env")) or \
           os.path.exists(os.path.join(parent_dir, "SKILL.md")):
            return parent_dir

    # Fallback: use script directory
    return script_dir


# Base directory for all data files
BASE_DIR = get_base_dir()

# Cache file for storing classifications (absolute path)
CACHE_FILE = os.path.join(BASE_DIR, "third_party_cache.json")

# Dynamic patterns file (auto-generated from LLM classifications, absolute path)
DYNAMIC_PATTERNS_FILE = os.path.join(BASE_DIR, "third_party_patterns.json")

# Debug mode - set JAR_IDENTIFIER_DEBUG=1 to enable
DEBUG_MODE = os.environ.get("JAR_IDENTIFIER_DEBUG", "").lower() in ("1", "true", "yes")


def debug_log(message: str):
    """Print debug message if debug mode is enabled."""
    if DEBUG_MODE:
        print(f"[DEBUG] {message}", file=sys.stderr)


# Import LLM client
try:
    from llm_client import get_llm_client
    LLM_CLIENT_AVAILABLE = True
    debug_log("LLM client imported successfully")
except ImportError as e:
    LLM_CLIENT_AVAILABLE = False
    debug_log(f"LLM client import failed: {e}")


def load_cache() -> Dict[str, Dict]:
    """Load classification cache from file."""
    if not os.path.exists(CACHE_FILE):
        return {}

    try:
        with open(CACHE_FILE, "r") as f:
            return json.load(f)
    except Exception:
        return {}


def save_cache(cache: Dict[str, Dict]):
    """Save classification cache to file."""
    try:
        with open(CACHE_FILE, "w") as f:
            json.dump(cache, f, indent=2)
    except Exception:
        pass


def load_dynamic_patterns() -> Dict[str, List[str]]:
    """Load dynamically generated third-party patterns."""
    if not os.path.exists(DYNAMIC_PATTERNS_FILE):
        return {"patterns": [], "vendors": []}

    try:
        with open(DYNAMIC_PATTERNS_FILE, "r") as f:
            return json.load(f)
    except Exception:
        return {"patterns": [], "vendors": []}


def save_dynamic_patterns(patterns: Dict[str, List[str]]):
    """Save dynamically generated third-party patterns."""
    try:
        with open(DYNAMIC_PATTERNS_FILE, "w") as f:
            json.dump(patterns, f, indent=2)
    except Exception:
        pass


def add_dynamic_pattern(pattern: str, vendor: Optional[str] = None):
    """Add a new pattern to dynamic patterns."""
    patterns = load_dynamic_patterns()

    # Add pattern if not already present
    if pattern not in patterns["patterns"]:
        patterns["patterns"].append(pattern)

    # Add vendor if provided and not already present
    if vendor and vendor not in patterns["vendors"]:
        patterns["vendors"].append(vendor)

    save_dynamic_patterns(patterns)


def extract_jar_metadata(jar_path: str) -> Dict[str, str]:
    """Extract metadata from JAR file for LLM analysis."""
    metadata = {
        "filename": os.path.basename(jar_path),
        "manifest": {},
        "package_structure": [],
        "pom_properties": {},
        "build_properties": {},
    }

    try:
        with zipfile.ZipFile(jar_path, "r") as zf:
            # Extract manifest
            manifest_path = "META-INF/MANIFEST.MF"
            if manifest_path in zf.namelist():
                manifest_content = zf.read(manifest_path).decode(
                    "utf-8", errors="ignore"
                )
                metadata["manifest"] = parse_manifest(manifest_content)

            # Extract package structure (sample classes)
            package_patterns = set()
            for name in zf.namelist():
                if name.endswith(".class"):
                    # Convert path to package name
                    class_path = name.replace("/", ".").replace(".class", "")
                    if "." in class_path:
                        package = ".".join(class_path.split(".")[:-1])
                        # Get top-level package
                        top_level = package.split(".")[0]
                        package_patterns.add(top_level)

            metadata["package_structure"] = sorted(list(package_patterns))

            # Extract pom.properties (Maven)
            pom_path = "META-INF/maven/pom.properties"
            if pom_path in zf.namelist():
                pom_content = zf.read(pom_path).decode("utf-8", errors="ignore")
                metadata["pom_properties"] = parse_properties(pom_content)

            # Extract build.properties (Gradle)
            build_path = "META-INF/gradle/build.properties"
            if build_path in zf.namelist():
                build_content = zf.read(build_path).decode("utf-8", errors="ignore")
                metadata["build_properties"] = parse_properties(build_content)

    except Exception as e:
        metadata["error"] = str(e)

    return metadata


def parse_manifest(manifest_content: str) -> Dict[str, str]:
    """Parse MANIFEST.MF content into key-value pairs."""
    manifest = {}
    for line in manifest_content.split("\n"):
        if ":" in line:
            key, value = line.split(":", 1)
            manifest[key.strip()] = value.strip()
    return manifest


def parse_properties(content: str) -> Dict[str, str]:
    """Parse properties file into key-value pairs."""
    props = {}
    for line in content.split("\n"):
        if "=" in line and not line.strip().startswith("#"):
            key, value = line.split("=", 1)
            props[key.strip()] = value.strip()
    return props


def classify_with_llm(
    jar_path: str, metadata: Dict[str, str]
) -> Tuple[bool, str, Dict[str, str]]:
    """
    Use LLM to classify JAR as third-party or custom.

    Simplified implementation:
    1. Extract only JAR filename
    2. Ask LLM(s) if it's an open-source component
    3. Use voting mechanism for decision
    4. If yes, extract pattern info and save to dynamic patterns

    Returns:
        (is_third_party, confidence, details)
        - is_third_party: True if third-party, False if custom
        - confidence: "high" | "medium" | "low"
        - details: Classification details and reasoning
    """
    filename = metadata.get("filename", "")

    details = {
        "filename": filename,
        "method": "llm_voting",
        "llm_details": {},
    }

    if not LLM_CLIENT_AVAILABLE:
        # LLM client not available, use fallback
        details["error"] = "LLM client not available"
        return False, "low", details

    try:
        # Get LLM client with .env file path
        # Use BASE_DIR which handles both project and skill installation scenarios
        env_file = os.path.join(BASE_DIR, '.env')
        debug_log(f"Looking for .env file at: {env_file}")

        client = get_llm_client(env_file)
        if not client.is_available():
            details["error"] = "No LLMs configured"
            debug_log("No LLMs configured after loading .env")
            return False, "low", details

        debug_log(f"LLM client available with {len(client.llms)} LLM(s) configured")

        # Ask LLM(s) if this is a third-party component
        is_third_party, confidence, llm_details = client.ask_is_third_party(filename)

        details["llm_details"] = llm_details

        if is_third_party:
            # Extract third-party info to build dynamic patterns
            third_party_info = client.extract_third_party_info(filename)
            details["third_party_info"] = third_party_info

            # Save pattern to dynamic patterns
            if "pattern" in third_party_info:
                add_dynamic_pattern(
                    third_party_info["pattern"], third_party_info.get("vendor")
                )
                details["pattern_added"] = third_party_info["pattern"]

        return is_third_party, confidence, details

    except Exception as e:
        details["error"] = str(e)
        return False, "low", details


def classify_jar(
    jar_path: str, cache: Optional[Dict[str, Dict]] = None
) -> Dict[str, any]:
    """
    Classify a JAR file as third-party or custom using LLM.

    Returns:
        {
            "is_third_party": bool,
            "confidence": str,
            "details": Dict,
            "suggested_pattern": Optional[str],
            "timestamp": str
        }
    """
    if cache is None:
        cache = load_cache()

    # Check cache first
    jar_name = os.path.basename(jar_path)
    if jar_name in cache:
        cached_result = cache[jar_name]
        # Return cached result
        return {
            "is_third_party": cached_result.get("is_third_party", False),
            "confidence": cached_result.get("confidence", "low"),
            "details": cached_result.get("details", {}),
            "suggested_pattern": cached_result.get("suggested_pattern"),
            "timestamp": cached_result.get("timestamp", ""),
            "cached": True,
        }

    # Extract metadata
    metadata = extract_jar_metadata(jar_path)

    # Classify with LLM
    is_third_party, confidence, details = classify_with_llm(jar_path, metadata)

    # Extract suggested pattern from details if available
    suggested_pattern = None
    if "third_party_info" in details and "pattern" in details["third_party_info"]:
        suggested_pattern = details["third_party_info"]["pattern"]

    result = {
        "is_third_party": is_third_party,
        "confidence": confidence,
        "details": details,
        "suggested_pattern": suggested_pattern,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "cached": False,
    }

    # Cache result
    cache[jar_name] = result
    save_cache(cache)

    return result


def get_new_patterns_to_add(cache: Dict[str, Dict]) -> List[str]:
    """
    Extract suggested patterns from LLM classifications.
    Returns list of unique patterns.
    """
    patterns = set()

    for jar_name, result in cache.items():
        if result.get("is_third_party") and result.get("suggested_pattern"):
            patterns.add(result["suggested_pattern"])

    return sorted(list(patterns))


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print(
            json.dumps(
                {"error": "Usage: third_party_classifier.py <jar_file>"}, indent=2
            )
        )
        sys.exit(1)

    jar_path = sys.argv[1]

    if not os.path.exists(jar_path):
        print(f"Error: JAR file not found: {jar_path}", file=sys.stderr)
        sys.exit(1)

    result = classify_jar(jar_path)
    print(json.dumps(result, indent=2, ensure_ascii=False))
