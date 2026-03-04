#!/usr/bin/env python3
"""
Wrapper for Dependency-Check CLI tool
Checks project dependencies for published security vulnerabilities
"""

import json
import sys
import os
import subprocess
from datetime import datetime


def run_dependency_check(jar_path):
    """Run Dependency-Check tool on JAR file"""
    # Path to Dependency-Check tool
    dependency_check_dir = r"D:\AI\jar-security-scanner\scripts\dependency-check-12.2.0-release\dependency-check"

    if os.name == "nt":  # Windows
        dependency_check = os.path.join(
            dependency_check_dir, "bin", "dependency-check.bat"
        )
    else:  # Unix/Linux
        dependency_check = os.path.join(
            dependency_check_dir, "bin", "dependency-check.sh"
        )

    if not os.path.exists(dependency_check):
        return {
            "error": f"Dependency-Check not found at {dependency_check}",
            "vulnerabilities": [],
        }

    # Create a temporary directory for the JAR file
    import tempfile

    with tempfile.TemporaryDirectory() as temp_dir:
        # Copy JAR to temp directory for scanning
        import shutil

        jar_copy = os.path.join(temp_dir, os.path.basename(jar_path))
        shutil.copy2(jar_path, jar_copy)

        try:
            # Run Dependency-Check
            # Dependency-Check scans project dependencies, not individual JARs
            # We'll scan the directory containing the JAR
            # Use --noupdate to skip network updates and avoid network-related failures
            result = subprocess.run(
                [
                    dependency_check,
                    "--scan",
                    jar_copy,
                    "--project",
                    os.path.basename(jar_path),
                    "--format",
                    "JSON",
                    "--out",
                    temp_dir,
                    "--noupdate",
                ],
                capture_output=True,
                text=True,
                timeout=300,  # 5 minute timeout
            )

            # Read the JSON report
            report_file = os.path.join(temp_dir, "dependency-check-report.json")
            if os.path.exists(report_file):
                with open(report_file, "r") as f:
                    report_data = json.load(f)

                # Parse Dependency-Check report format
                vulnerabilities = parse_dependency_check_report(report_data)
                return vulnerabilities
            else:
                return {
                    "error": "Dependency-Check report not generated",
                    "stdout": result.stdout,
                    "stderr": result.stderr,
                    "vulnerabilities": [],
                }

        except subprocess.TimeoutExpired:
            return {
                "error": "Dependency-Check timed out after 5 minutes",
                "vulnerabilities": [],
            }
        except Exception as e:
            return {
                "error": f"Error running Dependency-Check: {str(e)}",
                "vulnerabilities": [],
            }


def parse_dependency_check_report(report_data):
    """Parse Dependency-Check JSON report format"""
    vulnerabilities = []

    try:
        # Dependency-Check report structure
        # Format: { "dependencies": [ { "vulnerabilities": [...] } ] }
        dependencies = report_data.get("dependencies", [])

        for dep in dependencies:
            dep_vulns = dep.get("vulnerabilities", [])
            for vuln in dep_vulns:
                vulnerabilities.append(
                    {
                        "tool": "dependency-check",
                        "severity": map_severity(vuln.get("severity", "UNKNOWN")),
                        "cve": vuln.get("cve", "UNKNOWN"),
                        "title": vuln.get("name", "Unknown vulnerability"),
                        "description": vuln.get("description", ""),
                        "affected_component": dep.get(
                            "fileName", dep.get("fileName", "unknown")
                        ),
                        "remediation": vuln.get(
                            "fixedVersion", f"Upgrade to fixed version"
                        ),
                    }
                )

        return {
            "tool": "dependency-check",
            "tool_version": "12.2.0",
            "scan_timestamp": datetime.utcnow().isoformat() + "Z",
            "vulnerabilities": vulnerabilities,
        }

    except Exception as e:
        return {
            "error": f"Error parsing Dependency-Check report: {str(e)}",
            "vulnerabilities": [],
        }


def map_severity(severity):
    """Map Dependency-Check severity to standard format"""
    severity_map = {
        "CRITICAL": "CRITICAL",
        "HIGH": "HIGH",
        "MEDIUM": "MEDIUM",
        "LOW": "LOW",
        "UNKNOWN": "UNKNOWN",
    }
    return severity_map.get(severity.upper(), "UNKNOWN")


def main():
    if len(sys.argv) < 2:
        print(
            json.dumps(
                {"error": "Usage: dependency-check-wrapper.py <jar_file>"}, indent=2
            )
        )
        sys.exit(1)

    jar_path = sys.argv[1]

    if not os.path.exists(jar_path):
        print(
            json.dumps(
                {"error": f"JAR file not found: {jar_path}", "vulnerabilities": []},
                indent=2,
            )
        )
        sys.exit(1)

    result = run_dependency_check(jar_path)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
