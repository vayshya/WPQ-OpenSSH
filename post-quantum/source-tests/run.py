#!/usr/bin/env python3
"""Build and run isolated L1 MAYO source tests against a pinned liboqs tree."""

from __future__ import annotations

import argparse
import json
import re
import struct
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path

EXPECTED_SOURCE_COMMIT = "b1cbbb105ca2e1822ccbf8e981cd7a966ec23244"
STACK_OVERFLOW_STATUS = 0xC00000FD


def run_capture(command: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=timeout,
        check=False,
    )


def write_process_logs(result_dir: Path, stem: str,
                       process: subprocess.CompletedProcess[str]) -> None:
    (result_dir / f"{stem}.stdout.log").write_text(
        process.stdout or "", encoding="utf-8"
    )
    (result_dir / f"{stem}.stderr.log").write_text(
        process.stderr or "", encoding="utf-8"
    )


def verify_source_revision(source_dir: Path) -> tuple[str, str]:
    suffix = EXPECTED_SOURCE_COMMIT[-10:]
    if source_dir.name.startswith(suffix):
        return EXPECTED_SOURCE_COMMIT, "vcpkg source-directory commit suffix"

    git_marker = source_dir / ".git"
    if git_marker.exists():
        process = run_capture(
            ["git", "-C", str(source_dir), "rev-parse", "HEAD"], 20
        )
        revision = process.stdout.strip().lower()
        if process.returncode == 0 and revision == EXPECTED_SOURCE_COMMIT:
            return revision, "git rev-parse HEAD"

    raise RuntimeError(
        "The supplied liboqs source tree cannot be verified as "
        f"{EXPECTED_SOURCE_COMMIT}. Expected directory suffix {suffix} "
        "or a matching Git checkout."
    )


def read_vcpkg_toolchain_cache(source_dir: Path) -> dict[str, str]:
    cache = source_dir.parent.parent / "x64-clang-rel" / "CMakeCache.txt"
    if not cache.is_file():
        return {}

    values: dict[str, str] = {}
    patterns = {
        "compiler": r"^CMAKE_C_COMPILER:[^=]+=(.+)$",
        "cmake": r"^CMAKE_COMMAND:[^=]+=(.+)$",
        "ninja": r"^CMAKE_MAKE_PROGRAM:[^=]+=(.+)$",
        "rc": r"^CMAKE_RC_COMPILER:[^=]+=(.+)$",
        "mt": r"^CMAKE_MT:[^=]+=(.+)$",
    }
    contents = cache.read_text(encoding="utf-8", errors="replace")
    for key, pattern in patterns.items():
        match = re.search(pattern, contents, re.MULTILINE)
        if match:
            values[key] = match.group(1).strip()
    return values


def find_existing_tool(explicit: str | None, cached: str | None,
                       fallback: str) -> str:
    candidate = explicit or cached
    if candidate and Path(candidate).is_file():
        return candidate
    return explicit or fallback


def find_resource_compiler(explicit: str | None, cached: str | None,
                           manifest_tool: str) -> str:
    if explicit and Path(explicit).is_file():
        return explicit
    if cached and Path(cached).is_file():
        return cached
    manifest_path = Path(manifest_tool)
    sibling = manifest_path.with_name("rc.exe")
    if manifest_path.is_file() and sibling.is_file():
        return str(sibling)
    return explicit or "rc.exe"


def cmake_path(value: str) -> str:
    path = Path(value)
    return path.as_posix() if path.is_absolute() else value


def read_pe_stack_reserve(executable: Path) -> int:
    data = executable.read_bytes()
    if len(data) < 0x40:
        raise ValueError("File is too small to contain a PE header.")

    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_offset:pe_offset + 4] != b"PE\0\0":
        raise ValueError("Missing PE signature.")

    optional_header = pe_offset + 24
    magic = struct.unpack_from("<H", data, optional_header)[0]
    if magic == 0x20B:
        value_format = "<Q"
    elif magic == 0x10B:
        value_format = "<I"
    else:
        raise ValueError(f"Unsupported PE optional-header magic: 0x{magic:04X}")

    return struct.unpack_from(value_format, data, optional_header + 72)[0]


def save_report(result_dir: Path, report: dict) -> None:
    path = result_dir / "results.json"
    path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"RESULTS_JSON={path}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--liboqs-source", required=True, type=Path)
    parser.add_argument("--build-dir", type=Path)
    parser.add_argument("--results-dir", type=Path)
    parser.add_argument("--compiler")
    parser.add_argument("--cmake")
    parser.add_argument("--ninja")
    parser.add_argument("--rc")
    parser.add_argument("--mt")
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--parallel", type=int, default=4)
    args = parser.parse_args()

    source_dir = args.liboqs_source.resolve()
    if not (source_dir / "CMakeLists.txt").is_file():
        parser.error(f"Not a liboqs source directory: {source_dir}")

    try:
        source_revision, revision_evidence = verify_source_revision(source_dir)
    except RuntimeError as error:
        print(f"SOURCE_IDENTITY_ERROR: {error}", file=sys.stderr)
        return 2

    cached_tools = read_vcpkg_toolchain_cache(source_dir)
    compiler = find_existing_tool(
        args.compiler, cached_tools.get("compiler"), "clang-cl"
    )
    cmake = find_existing_tool(args.cmake, cached_tools.get("cmake"), "cmake")
    ninja = find_existing_tool(args.ninja, cached_tools.get("ninja"), "ninja")
    mt = find_existing_tool(args.mt, cached_tools.get("mt"), "mt.exe")
    rc = find_resource_compiler(args.rc, cached_tools.get("rc"), mt)

    stamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
    script_dir = Path(__file__).resolve().parent
    result_dir = args.results_dir or (script_dir / "results" / f"run-{stamp}")
    result_dir.mkdir(parents=True, exist_ok=False)

    build_dir = args.build_dir
    if build_dir is None:
        build_dir = (
            Path(tempfile.gettempdir())
            / "WPQ-OpenSSH-OQS-source-tests"
            / f"build-{stamp}"
        )
    build_dir = build_dir.resolve()

    report = {
        "test_id": "T-OQS-SOURCE-UNIT-001",
        "overall_status": "NOT_RUN",
        "source": {
            "repository": "https://github.com/open-quantum-safe/liboqs",
            "commit": source_revision,
            "identity_evidence": revision_evidence,
            "directory": str(source_dir),
        },
        "build": {
            "directory": str(build_dir),
            "compiler": compiler,
            "cmake": cmake,
            "ninja": ninja,
            "resource_compiler": rc,
            "manifest_tool": mt,
            "configuration": "Release",
            "generator": "Ninja",
            "oqs_dist_build": True,
            "oqs_minimal_build": "SIG_mayo",
            "openssl": False,
            "shared_libs": False,
            "product_oqs_dll_linked": False,
            "liboqs_oqs_target_linked": False,
            "public_oqs_sig_api_used": False,
        },
        "cases": [],
    }

    configure_command = [
        cmake_path(cmake),
        "-S", cmake_path(str(script_dir)),
        "-B", cmake_path(str(build_dir)),
        "-G", "Ninja",
        f"-DCMAKE_MAKE_PROGRAM={cmake_path(ninja)}",
        f"-DCMAKE_RC_COMPILER={cmake_path(rc)}",
        f"-DCMAKE_MT={cmake_path(mt)}",
        f"-DLIBOQS_SOURCE_DIR={cmake_path(str(source_dir))}",
        "-DCMAKE_BUILD_TYPE=Release",
        f"-DCMAKE_C_COMPILER={cmake_path(compiler)}",
    ]

    try:
        configure = run_capture(configure_command, 300)
    except (subprocess.TimeoutExpired, OSError) as error:
        report["overall_status"] = "BUILD_FAILED"
        report["build_error"] = f"CMake configure could not complete: {error}"
        save_report(result_dir, report)
        return 2

    write_process_logs(result_dir, "configure", configure)
    if configure.returncode != 0:
        report["overall_status"] = "BUILD_FAILED"
        report["build_error"] = f"CMake configure exit code {configure.returncode}"
        save_report(result_dir, report)
        return 2

    build_command = [
        cmake_path(cmake), "--build", cmake_path(str(build_dir)),
        "--config", "Release",
        "--target",
        "mayo2_source_test",
        "mayo5_source_test_1m",
        "mayo5_source_test_2m",
        "--parallel", str(args.parallel),
    ]
    try:
        build = run_capture(build_command, 600)
    except (subprocess.TimeoutExpired, OSError) as error:
        report["overall_status"] = "BUILD_FAILED"
        report["build_error"] = f"CMake build could not complete: {error}"
        save_report(result_dir, report)
        return 2

    write_process_logs(result_dir, "build", build)
    if build.returncode != 0:
        report["overall_status"] = "BUILD_FAILED"
        report["build_error"] = f"CMake build exit code {build.returncode}"
        save_report(result_dir, report)
        return 2

    cases = [
        {
            "id": "MAYO2-SOURCE-1M",
            "target": "mayo2_source_test",
            "algorithm": "MAYO-2",
            "stack_reserve_bytes": 1048576,
            "role": "positive_control",
        },
        {
            "id": "MAYO5-SOURCE-1M",
            "target": "mayo5_source_test_1m",
            "algorithm": "MAYO-5",
            "stack_reserve_bytes": 1048576,
            "role": "known_stack_regression",
        },
        {
            "id": "MAYO5-SOURCE-2M",
            "target": "mayo5_source_test_2m",
            "algorithm": "MAYO-5",
            "stack_reserve_bytes": 2097152,
            "role": "diagnostic_stack_control",
        },
    ]
    for case in cases:
        executable = build_dir / "bin" / f"{case['target']}.exe"
        if not executable.is_file():
            case["status"] = "FAIL"
            case["failure"] = f"Executable not found: {executable}"
            report["cases"].append(case)
            continue

        try:
            actual_reserve = read_pe_stack_reserve(executable)
        except (OSError, ValueError, struct.error) as error:
            case["status"] = "FAIL"
            case["failure"] = f"Could not verify PE stack reserve: {error}"
            report["cases"].append(case)
            continue

        case["pe_stack_reserve_bytes"] = actual_reserve
        if actual_reserve != case["stack_reserve_bytes"]:
            case["status"] = "FAIL"
            case["failure"] = (
                f"PE stack reserve mismatch: actual={actual_reserve}, "
                f"expected={case['stack_reserve_bytes']}"
            )
            report["cases"].append(case)
            continue

        try:
            process = run_capture([str(executable)], args.timeout)
            write_process_logs(result_dir, case["id"], process)
            raw_code = process.returncode
            exit_code = raw_code & 0xFFFFFFFF
            case["return_code"] = raw_code
            case["return_code_hex"] = f"0x{exit_code:08X}"
            case["stdout_log"] = f"{case['id']}.stdout.log"
            case["stderr_log"] = f"{case['id']}.stderr.log"

            if case["id"] == "MAYO5-SOURCE-1M":
                if (
                    exit_code == STACK_OVERFLOW_STATUS
                    and "mayo_keypair: PASS" in process.stdout
                    and "mayo_sign_signature: START" in process.stdout
                ):
                    case["status"] = "EXPECTED_FAIL"
                    case["failure"] = "Stack overflow during direct mayo_sign_signature() call"
                elif exit_code == 0:
                    case["status"] = "UNEXPECTED_PASS"
                    case["note"] = (
                        "The known 1 MiB stack failure did not reproduce; "
                        "review whether the implementation or build changed."
                    )
                else:
                    case["status"] = "FAIL"
                    case["failure"] = (
                        "MAYO-5 did not reach the expected signing stack overflow"
                    )
            elif (
                exit_code == 0
                and "mayo_keypair: PASS" in process.stdout
                and "mayo_sign_signature: PASS" in process.stdout
                and "mayo_verify: PASS" in process.stdout
                and "modified_message_rejection: PASS" in process.stdout
                and "tamper_rejection: PASS" in process.stdout
            ):
                case["status"] = "PASS"
            else:
                case["status"] = "FAIL"
                case["failure"] = "Direct mayo.c component keygen/sign/verify test failed"
        except subprocess.TimeoutExpired as error:
            case["status"] = "TIMEOUT"
            case["failure"] = str(error)

        report["cases"].append(case)

    statuses = [case["status"] for case in report["cases"]]
    if any(status in {"FAIL", "TIMEOUT"} for status in statuses):
        report["overall_status"] = "FAIL"
    elif "UNEXPECTED_PASS" in statuses:
        report["overall_status"] = "REVIEW_REQUIRED"
    elif "EXPECTED_FAIL" in statuses:
        report["overall_status"] = "PASS_WITH_EXPECTED_FAILURES"
    else:
        report["overall_status"] = "PASS"

    save_report(result_dir, report)
    for case in report["cases"]:
        print(
            f"{case['id']}: {case['status']} "
            f"{case.get('return_code_hex', case.get('failure', ''))}"
            f" PE_STACK={case.get('pe_stack_reserve_bytes', 'unverified')}"
        )
    print(f"OVERALL_STATUS={report['overall_status']}")

    return 1 if report["overall_status"] in {"FAIL", "REVIEW_REQUIRED"} else 0


if __name__ == "__main__":
    raise SystemExit(main())
