#!/usr/bin/env python3
"""Compare default, liboqs-equivalent and larger linker stack reserves."""
from __future__ import annotations
import argparse, datetime as dt, json, os, platform, subprocess, sys, time, re, shutil
from pathlib import Path

# Exact linker-built stack-reserve boundary matrix. 1 MiB is the required
# negative boundary; >=2 MiB are required positive controls. Intermediate
# points characterize the transition and may legitimately fall on either side.
SIZES = (
    ("default-1MiB", 1048576, 1048576, "required-negative"),
    ("1.125MiB", 1179648, 1179648, "boundary-probe"),
    ("1.25MiB", 1310720, 1310720, "boundary-probe"),
    ("1.5MiB", 1572864, 1572864, "boundary-probe"),
    ("2MiB", 2097152, 2097152, "required-positive"),
    ("4MiB", 4194304, 4194304, "required-positive"),
    ("liboqs-8192000B", 8192000, 8192000, "required-positive"),
    ("8MiB", 8388608, 8388608, "required-positive"),
)
ALGORITHMS = ("mayo5", "ecdsa_nistp521_mayo5")
OVERFLOW = "0xC00000FD"


def sha256(path):
    import hashlib
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def pe_stack_info(path):
    import struct
    data = path.read_bytes()
    if data[:2] != b"MZ":
        raise ValueError(f"{path} is not MZ")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("missing PE signature")
    machine = struct.unpack_from("<H", data, pe + 4)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic != 0x20B or machine != 0x8664:
        raise ValueError(f"expected PE32+ x64, got {machine:#x}/{magic:#x}")
    return (struct.unpack_from("<Q", data, opt + 72)[0],
            struct.unpack_from("<Q", data, opt + 80)[0], machine)


def run_binary(command, cwd, env, log_dir, label, timeout, input_text=None):
    started = time.monotonic()
    input_bytes = input_text.encode("utf-8") if input_text is not None else None
    previous_error_mode = None
    kernel32 = None
    if os.name == "nt":
        import ctypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.SetErrorMode.argtypes = [ctypes.c_uint]
        kernel32.SetErrorMode.restype = ctypes.c_uint
        previous_error_mode = kernel32.SetErrorMode(0x0001 | 0x8000)
    try:
        p = subprocess.run(command, cwd=cwd, env=env, input=input_bytes,
                           capture_output=True, timeout=timeout)
        stdout_bytes, stderr_bytes, rc, timed = p.stdout, p.stderr, p.returncode, False
    except subprocess.TimeoutExpired as e:
        stdout_bytes, stderr_bytes = e.stdout or b"", e.stderr or b""
        rc, timed = None, True
    finally:
        if kernel32 is not None and previous_error_mode is not None:
            kernel32.SetErrorMode(previous_error_mode)
    stdout = stdout_bytes.decode("utf-8", "replace")
    stderr = stderr_bytes.decode("utf-8", "replace")
    elapsed = round(time.monotonic() - started, 3)
    (log_dir / f"{label}.stdout.txt").write_text(stdout, encoding="utf-8")
    (log_dir / f"{label}.stderr.txt").write_text(stderr, encoding="utf-8")
    exit_hex = f"0x{rc & 0xffffffff:08X}" if rc is not None else None
    failure_kind = "WINDOWS_DLL_NOT_FOUND" if exit_hex == "0xC0000135" else None
    if failure_kind:
        stderr += "\nWindows Loader: STATUS_DLL_NOT_FOUND (0xC0000135); see captured process exit status."
        (log_dir / f"{label}.stderr.txt").write_text(stderr, encoding="utf-8")
    return {"command": command, "exit_code": rc,
            "exit_code_hex": exit_hex, "failure_kind": failure_kind,
            "timed_out": timed, "elapsed_seconds": elapsed,
            "stdout_log": f"{label}.stdout.txt", "stderr_log": f"{label}.stderr.txt",
            "stdout": stdout[-4000:], "stderr": stderr[-4000:],
            "status": "PASS" if rc == 0 and not timed else ("TIMEOUT" if timed else "FAIL")}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--timeout", type=int, default=180)
    ap.add_argument("--msbuild")
    ap.add_argument("--int-dir", type=Path)
    a = ap.parse_args()

    repo = a.repo.resolve()
    openssh = repo / "contrib" / "win32" / "openssh"
    project = openssh / "keygen.vcxproj"
    product = repo / "bin" / "x64" / "Release"
    source_exe, dll = product / "ssh-keygen.exe", product / "oqs.dll"
    if not project.is_file() or not source_exe.is_file() or not dll.is_file():
        raise SystemExit("missing keygen project or product artifacts")
    original_hash, dll_hash = sha256(source_exe), sha256(dll)
    reserve, commit, machine = pe_stack_info(source_exe)
    if reserve != 8388608:
        raise SystemExit(f"product precondition: reserve={reserve}, expected=8388608 (8 MiB)")

    candidates = [Path(a.msbuild).resolve()] if a.msbuild else []
    for root in (Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")),
                 Path(os.environ.get("ProgramFiles", r"C:\Program Files"))):
        candidates += [
            root / "Microsoft Visual Studio/18/BuildTools/MSBuild/Current/Bin/MSBuild.exe",
            root / "Microsoft Visual Studio/17/BuildTools/MSBuild/Current/Bin/MSBuild.exe"]
    msbuild = next((p for p in candidates if p.is_file()), None)
    if msbuild is None:
        raise SystemExit("MSBuild.exe not found")
    vsdevcmd = msbuild.parents[3] / "Common7/Tools/VsDevCmd.bat"
    if not vsdevcmd.is_file():
        raise SystemExit(f"VsDevCmd.bat not found: {vsdevcmd}")
    setup = subprocess.run(
        f'call "{vsdevcmd}" -arch=amd64 -host_arch=amd64 >nul && set',
        shell=True, capture_output=True, text=True, errors="replace")
    if setup.returncode:
        raise SystemExit(f"VsDevCmd failed ({setup.returncode}): {setup.stderr}")
    build_env = os.environ.copy()
    for line in setup.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            if k:
                build_env[k] = v
    build_env.pop("OQSStackReserveBytes", None)
    runtime_env = os.environ.copy()

    portfile = openssh / "vcpkg_overlay_ports" / "liboqs" / "portfile.cmake"
    config_header = openssh / "vcpkg_installed" / "x64-clang" / "include" / "oqs" / "oqsconfig.h"
    if not portfile.is_file() or not config_header.is_file():
        raise SystemExit("missing pinned liboqs portfile or generated oqsconfig.h")
    ref_match = re.search(r"\bREF\s+([0-9a-f]{40})", portfile.read_text(encoding="utf-8"))
    if not ref_match:
        raise SystemExit("could not read pinned liboqs source revision")
    config_text = config_header.read_text(encoding="utf-8")
    enabled_families = sorted(set(re.findall(
        r"^#define (OQS_ENABLE_(?:SIG|KEM)_[A-Z0-9_]+) 1$", config_text, flags=re.MULTILINE)))
    mayo5_enabled = "#define OQS_ENABLE_SIG_mayo_5 1" in config_text.splitlines()
    if not mayo5_enabled:
        raise SystemExit("MAYO5 is not enabled in the exact product oqsconfig.h")

    out = a.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    intermediate = a.int_dir.resolve() if a.int_dir else out / "intermediate"
    meta = {
        "test_id": "T-OQS-DLL-STACK-001", "supersedes": "T-OQS-DLL-STACK-LINK-001",
        "classification": "acceptance", "normative": True,
        "boundary_contract": {
            "required_negative_reserve_bytes": 1048576,
            "required_positive_minimum_reserve_bytes": 2097152,
            "expected_negative_status": OVERFLOW,
            "intermediate_points_are_characterization_only": True
        }, "started_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "host": platform.node(), "platform": platform.platform(), "python": sys.version,
        "repo": str(repo),
        "git_head": subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                                   capture_output=True, text=True, check=True).stdout.strip(),
        "msbuild": str(msbuild), "vsdevcmd": str(vsdevcmd), "project": str(project),
        "source_executable": str(source_exe), "source_executable_sha256": original_hash,
        "oqs_dll": str(dll), "oqs_dll_sha256": dll_hash,
        "liboqs_source_revision": ref_match.group(1),
        "oqs_config_header": str(config_header),
        "oqs_config_header_sha256": sha256(config_header),
        "enabled_oqs_algorithm_families": enabled_families,
        "mayo5_enabled_in_oqs_config": "#define OQS_ENABLE_SIG_mayo_5 1" in config_text.splitlines(),
        "pe_machine": f"0x{machine:04X}", "baseline_stack_reserve_bytes": reserve,
        "baseline_stack_commit_bytes": commit,
        "product_support_minimum_reserve_bytes": 2097152,
        "product_support_status": (
            "NOT_SUPPORTED_AT_SHIPPED_RESERVE" if reserve < 2097152
            else "STACK_RESERVE_GATE_PASS_FULL_PRODUCT_MATRIX_REQUIRED"
        ),
        "product_support_reason": (
            "The shipped ssh-keygen.exe PE reserve is 8 MiB, above the validated 2 MiB minimum; "
            "the stack-reserve gate passes, pending full product algorithm-matrix acceptance."
            if reserve < 2097152 else
            "The shipped PE reserve meets the stack-reserve gate; full product algorithm-matrix acceptance remains required."
        ),
        "stack_variants": [{"label": label, "reserve_bytes": value,
                            "override_bytes": override, "boundary_role": role}
                           for label, value, override, role in SIZES],
        "algorithms": list(ALGORITHMS), "builds": [], "cases": []}

    for label, expected_bytes, override_bytes, boundary_role in SIZES:
        build_dir = out / "build" / f"stack-{label}"
        build_dir.mkdir(parents=True, exist_ok=True)
        variant_intermediate = intermediate / f"stack-{label}"
        variant_intermediate.mkdir(parents=True, exist_ok=True)
        cmd = [str(msbuild), str(project), "/nologo", "/m:1", "/t:Build", "/v:minimal",
               f"/p:SolutionDir={openssh}\\", "/p:Configuration=Release", "/p:Platform=x64",
               f"/p:OutDir={build_dir}\\", f"/p:IntDir={variant_intermediate}\\",
               "/p:BuildProjectReferences=false"]
        if override_bytes is not None:
            cmd.append(f"/p:OQSStackReserveBytes={override_bytes}")
        p = subprocess.run(cmd, cwd=openssh, env=build_env, capture_output=True,
                           text=True, encoding="utf-8", errors="replace")
        (build_dir / "build.stdout.txt").write_text(p.stdout, encoding="utf-8")
        (build_dir / "build.stderr.txt").write_text(p.stderr, encoding="utf-8")
        tlog = variant_intermediate / "ssh-keygen.tlog" / "link.command.1.tlog"
        linker_command = tlog.read_bytes().decode("utf-16le", "replace") if tlog.is_file() else ""
        expected_switch = f'/STACK:"{expected_bytes}"'
        switch_ok = expected_switch.upper() in linker_command.upper()
        build = {"stack_label": label, "stack_reserve_bytes": expected_bytes,
                 "override_bytes": override_bytes, "boundary_role": boundary_role,
                 "intermediate_directory": str(variant_intermediate),
                 "command": cmd, "exit_code": p.returncode,
                 "stdout": p.stdout[-5000:], "stderr": p.stderr[-5000:],
                 "linker_command_tlog": linker_command[-8000:],
                 "expected_linker_stack_switch": expected_switch,
                 "linker_stack_switch_verified": switch_ok,
                 "status": "PASS" if p.returncode == 0 and switch_ok else "FAIL"}
        meta["builds"].append(build)
        exe = build_dir / "ssh-keygen.exe"
        if p.returncode or not exe.is_file():
            for alg in ALGORITHMS:
                meta["cases"].append({"stack_label": label, "stack_reserve_bytes": expected_bytes,
                                      "algorithm": alg, "case_status": "BUILD_FAILED"})
            continue
        runtime_dll = build_dir / "oqs.dll"
        shutil.copy2(dll, runtime_dll)
        runtime_dll_hash = sha256(runtime_dll)
        if runtime_dll_hash != dll_hash:
            raise SystemExit(f"test runtime oqs.dll hash mismatch for {label}: {runtime_dll_hash}")
        actual, actual_commit, _ = pe_stack_info(exe)
        if actual != expected_bytes:
            for alg in ALGORITHMS:
                meta["cases"].append({"stack_label": label, "stack_reserve_bytes": actual,
                                      "expected_stack_reserve_bytes": expected_bytes,
                                      "algorithm": alg, "case_status": "PE_RESERVE_MISMATCH"})
            continue

        for alg in ALGORITHMS:
            d = build_dir / alg
            d.mkdir()
            env = runtime_env.copy()
            env["PATH"] = str(product) + os.pathsep + env.get("PATH", "")
            payload = "WPQ-OpenSSH OQS linker stack acceptance payload v1\n"
            message = d / "fixed-message.txt"
            message.write_bytes(payload.encode("ascii"))
            key = d / "test_key"
            case = {"case_id": f"linker-stack-{label}__{alg}", "stack_label": label,
                    "algorithm": alg, "stack_reserve_bytes": actual,
                    "expected_stack_reserve_bytes": expected_bytes,
                    "stack_reserve_mib": round(actual / 1048576, 4),
                    "stack_commit_bytes": actual_commit, "executable": str(exe),
                    "executable_sha256": sha256(exe),
                    "build_mode": "OQSStackReserveBytes",
                    "runtime_oqs_dll": str(runtime_dll),
                    "runtime_oqs_dll_sha256": runtime_dll_hash,
                    "boundary_role": boundary_role}
            kg = run_binary([str(exe), "-q", "-t", alg, "-N", "", "-f", str(key)],
                            d, env, d, "keygen", a.timeout)
            case["keygen"] = kg
            sign = run_binary([str(exe), "-Y", "sign", "-f", str(key), "-n",
                               "wpq-oqs-linker-stack-test", str(message)],
                              d, env, d, "sign", a.timeout) if kg["status"] == "PASS" else {
                                  "status": "NOT RUN", "reason": "keygen did not pass"}
            case["sign"] = sign
            signature = d / "fixed-message.txt.sig"
            verify = {"status": "NOT RUN", "reason": "signing did not pass"}
            if sign.get("status") == "PASS" and signature.is_file():
                fields = (d / "test_key.pub").read_text(encoding="utf-8").strip().split()
                if len(fields) >= 2:
                    allowed = d / "allowed_signers"
                    allowed.write_text(f"wpq-linker-test-user {fields[0]} {fields[1]}\n", encoding="ascii")
                    verify = run_binary(
                        [str(exe), "-Y", "verify", "-f", str(allowed), "-I",
                         "wpq-linker-test-user", "-n", "wpq-oqs-linker-stack-test",
                         "-s", str(signature)], d, env, d, "verify", a.timeout,
                        input_text=payload)
                else:
                    verify = {"status": "ERROR", "reason": "invalid public key"}
            case["verify"] = verify
            case["private_key_created"] = key.is_file()
            if key.exists():
                key.unlink()
            case["private_key_removed"] = not key.exists()
            ops_pass = all(case[k].get("status") == "PASS" for k in ("keygen", "sign", "verify"))
            overflow_only = (
                kg.get("status") == "PASS"
                and sign.get("status") == "FAIL"
                and sign.get("exit_code_hex") == OVERFLOW
                and verify.get("status") == "NOT RUN"
                and case["private_key_removed"]
            )
            if boundary_role == "required-negative":
                if overflow_only:
                    case["case_status"] = "EXPECTED_FAIL"
                    case["assertion"] = "1 MiB signing must terminate with STATUS_STACK_OVERFLOW (0xC00000FD)"
                elif ops_pass and case["private_key_removed"]:
                    case["case_status"] = "UNEXPECTED_PASS"
                    case["assertion"] = "1 MiB no longer reproduces the required stack-overflow boundary"
                else:
                    case["case_status"] = "FAIL"
                    case["assertion"] = "1 MiB failed for a reason other than the required 0xC00000FD signing overflow"
            elif boundary_role == "boundary-probe":
                if ops_pass and case["private_key_removed"]:
                    case["case_status"] = "PASS"
                    case["observed_boundary_side"] = "above"
                elif overflow_only:
                    case["case_status"] = "EXPECTED_FAIL"
                    case["observed_boundary_side"] = "below"
                else:
                    case["case_status"] = "FAIL"
                    case["assertion"] = "intermediate reserve failed for an unexpected reason"
            else:
                case["case_status"] = "PASS" if ops_pass and case["private_key_removed"] else "FAIL"
                case["assertion"] = "all keygen/sign/verify operations must pass at and above 2 MiB"
            meta["cases"].append(case)
            print(f"{case['case_id']}: {case['case_status']} keygen={kg['status']} sign={sign.get('status')} verify={verify['status']}")

    meta["source_executable_sha256_after"] = sha256(source_exe)
    meta["oqs_dll_sha256_after"] = sha256(dll)
    meta["original_product_artifacts_unchanged"] = (
        original_hash == meta["source_executable_sha256_after"]
        and dll_hash == meta["oqs_dll_sha256_after"])
    states = [c.get("case_status") for c in meta["cases"]]
    required_negative = [c for c in meta["cases"] if c.get("boundary_role") == "required-negative"]
    required_positive = [c for c in meta["cases"] if c.get("boundary_role") == "required-positive"]
    boundary_probes = [c for c in meta["cases"] if c.get("boundary_role") == "boundary-probe"]
    negative_pass = len(required_negative) == len(ALGORITHMS) and all(
        c.get("case_status") == "EXPECTED_FAIL" for c in required_negative)
    positive_pass = len(required_positive) == len(ALGORITHMS) * 4 and all(
        c.get("case_status") == "PASS" for c in required_positive)
    probes_pass = len(boundary_probes) == len(ALGORITHMS) * 3 and all(
        c.get("case_status") in ("PASS", "EXPECTED_FAIL") for c in boundary_probes)
    builds_pass = len(meta["builds"]) == len(SIZES) and all(b["status"] == "PASS" for b in meta["builds"])
    pe_pass = len(meta["cases"]) == len(SIZES) * len(ALGORITHMS) and all(
        c.get("stack_reserve_bytes") == c.get("expected_stack_reserve_bytes")
        for c in meta["cases"] if "expected_stack_reserve_bytes" in c)
    if (negative_pass and positive_pass and probes_pass and builds_pass and pe_pass
            and meta["original_product_artifacts_unchanged"]):
        meta["acceptance_status"] = "PASS"
    elif all(c.get("case_status") == "UNEXPECTED_PASS" for c in required_negative):
        meta["acceptance_status"] = "REVIEW_REQUIRED"
    else:
        meta["acceptance_status"] = "FAIL"
    meta["boundary_assertions"] = {
        "1MiB_exact_stack_overflow_for_both_algorithms": negative_pass,
        "2MiB_and_larger_full_operation_success": positive_pass,
        "intermediate_probes_classified_without_unexpected_errors": probes_pass,
        "all_linker_commands_and_pe_reserves_verified": builds_pass and pe_pass,
        "original_product_artifacts_unchanged": meta["original_product_artifacts_unchanged"]
    }
    meta["intermediate_boundary_observations"] = [
        {"algorithm": c.get("algorithm"), "reserve_bytes": c.get("stack_reserve_bytes"),
         "case_status": c.get("case_status"), "observed_boundary_side": c.get("observed_boundary_side")}
        for c in boundary_probes
    ]
    meta["controls_are_non_normative"] = False
    meta["finished_utc"] = dt.datetime.now(dt.timezone.utc).isoformat()
    (out / "results.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"RESULTS_JSON={out / 'results.json'}")
    print(f"ACCEPTANCE_STATUS={meta['acceptance_status']}")
    return 0 if meta["acceptance_status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
