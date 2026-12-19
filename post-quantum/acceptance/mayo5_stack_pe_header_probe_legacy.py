#!/usr/bin/env python3
"""LEGACY exploratory PE-header-patched probe; not an acceptance test."""
from __future__ import annotations
import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

REQUIRED_RESERVE_MIB = 1
CONTROL_RESERVES_MIB = (2, 4, 8)
ALGORITHMS = ("mayo5", "ecdsa_nistp521_mayo5")


def sha256(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def pe_stack_info(path):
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
    return (
        struct.unpack_from("<Q", data, opt + 72)[0],
        struct.unpack_from("<Q", data, opt + 80)[0],
        machine,
    )


def set_stack_reserve(source, target, size_mib):
    shutil.copy2(source, target)
    data = bytearray(target.read_bytes())
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    struct.pack_into("<Q", data, pe + 24 + 72, size_mib * 1024 * 1024)
    target.write_bytes(data)
    if pe_stack_info(target)[0] != size_mib * 1024 * 1024:
        raise RuntimeError("PE reserve verification failed")


def run_command(command, cwd, env, log_dir, label, timeout, input_text=None):
    started = time.monotonic()
    try:
        p = subprocess.run(
            command, cwd=cwd, env=env, input=input_text,
            capture_output=True, text=True, errors="replace", timeout=timeout
        )
        stdout, stderr, rc, timed = p.stdout, p.stderr, p.returncode, False
    except subprocess.TimeoutExpired as e:
        stdout = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        stderr = e.stderr.decode(errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
        rc, timed = None, True
    elapsed = round(time.monotonic() - started, 3)
    (log_dir / f"{label}.stdout.txt").write_text(stdout, encoding="utf-8")
    (log_dir / f"{label}.stderr.txt").write_text(stderr, encoding="utf-8")
    return {
        "command": command,
        "exit_code": rc,
        "exit_code_hex": f"0x{rc & 0xffffffff:08X}" if rc is not None else None,
        "timed_out": timed,
        "elapsed_seconds": elapsed,
        "stdout_log": f"{label}.stdout.txt",
        "stderr_log": f"{label}.stderr.txt",
        "stdout": stdout[-4000:],
        "stderr": stderr[-4000:],
        "status": "PASS" if rc == 0 and not timed else ("TIMEOUT" if timed else "FAIL"),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--timeout", type=int, default=180)
    a = ap.parse_args()

    repo = a.repo.resolve()
    bindir = repo / "bin" / "x64" / "Release"
    src, dll = bindir / "ssh-keygen.exe", bindir / "oqs.dll"
    if not src.is_file() or not dll.is_file():
        raise SystemExit(f"missing artifacts: {src} / {dll}")

    base, base_commit, machine = pe_stack_info(src)
    if base != REQUIRED_RESERVE_MIB * 1024 * 1024:
        raise SystemExit(
            f"acceptance precondition failed: ssh-keygen.exe reserve is {base} bytes, "
            f"expected {REQUIRED_RESERVE_MIB} MiB"
        )

    out = a.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    msg_text = "WPQ-OpenSSH OQS stack acceptance payload v1\n"
    msg_hash_input = msg_text
    msg = out / "fixed-message.txt"
    msg.write_text(msg_text, encoding="ascii")
    env = os.environ.copy()
    env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")

    portfile = repo / "contrib" / "win32" / "openssh" / "vcpkg_overlay_ports" / "liboqs" / "portfile.cmake"
    config_header = repo / "contrib" / "win32" / "openssh" / "vcpkg_installed" / "x64-clang" / "include" / "oqs" / "oqsconfig.h"
    if not portfile.is_file() or not config_header.is_file():
        raise SystemExit(f"missing liboqs provenance/configuration input: {portfile} / {config_header}")
    port_text = portfile.read_text(encoding="utf-8")
    ref_match = re.search(r"\bREF\s+([0-9a-f]{40})", port_text)
    if not ref_match:
        raise SystemExit("could not identify the pinned liboqs REF in the vcpkg overlay port")
    config_text = config_header.read_text(encoding="utf-8")
    enabled_families = sorted(set(re.findall(
        r"^#define (OQS_ENABLE_(?:SIG|KEM)_[A-Z0-9_]+) 1$",
        config_text, flags=re.MULTILINE
    )))

    meta = {
        "test_id": "T-OQS-DLL-STACK-PE-PROBE-LEGACY",
        "classification": "legacy-exploratory",
        "normative": False,
        "requirement_ids": ["OQS-DLL-001", "OQS-DLL-002"],
        "acceptance_reserve_mib": REQUIRED_RESERVE_MIB,
        "control_reserves_mib": list(CONTROL_RESERVES_MIB),
        "started_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "host": platform.node(),
        "platform": platform.platform(),
        "python": sys.version,
        "repo": str(repo),
        "source_executable": str(src),
        "source_executable_sha256": sha256(src),
        "oqs_dll": str(dll),
        "oqs_dll_sha256": sha256(dll),
        "liboqs_source_revision": ref_match.group(1),
        "liboqs_overlay_portfile": str(portfile),
        "oqs_config_header": str(config_header),
        "oqs_config_header_sha256": sha256(config_header),
        "enabled_oqs_algorithm_families": enabled_families,
        "mayo5_enabled_in_oqs_config": bool(re.search(
            r"^#define OQS_ENABLE_SIG_mayo_5 1$", config_text, flags=re.MULTILINE
        )),
        "pe_machine": f"0x{machine:04X}",
        "baseline_stack_reserve_bytes": base,
        "baseline_stack_commit_bytes": base_commit,
        "algorithms": list(ALGORITHMS),
        "fixed_message_sha256": sha256(msg),
        "cases": [],
    }
    try:
        meta["git_head"] = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=True
        ).stdout.strip()
    except Exception as e:
        meta["git_head_error"] = repr(e)

    overall_pass = True
    for size in (REQUIRED_RESERVE_MIB,) + CONTROL_RESERVES_MIB:
        for alg in ALGORITHMS:
            cid = f"stack-{size}MiB__{alg}"
            d = out / cid
            d.mkdir()
            exe = d / "ssh-keygen.exe"
            set_stack_reserve(src, exe, size)
            reserve, commit, _ = pe_stack_info(exe)
            key = d / "test_key"
            case_message = d / "fixed-message.txt"
            shutil.copy2(msg, case_message)
            case = {
                "case_id": cid,
                "stack_reserve_bytes": reserve,
                "stack_commit_bytes": commit,
                "algorithm": alg,
                "role": "acceptance" if size == REQUIRED_RESERVE_MIB else "diagnostic-control",
            }
            kg = run_command(
                [str(exe), "-q", "-t", alg, "-N", "", "-f", str(key)],
                d, env, d, "keygen", a.timeout
            )
            case["keygen"] = kg
            if kg["status"] == "PASS":
                sign = run_command(
                    [str(exe), "-Y", "sign", "-f", str(key), "-n", "wpq-oqs-stack-test", str(case_message)],
                    d, env, d, "sign", a.timeout
                )
            else:
                sign = {"status": "NOT RUN", "reason": "key generation did not pass"}
            case["sign"] = sign

            signature_path = d / "fixed-message.txt.sig"
            verify = {"status": "NOT RUN", "reason": "signing did not pass"}
            if sign.get("status") == "PASS" and signature_path.is_file():
                pub_line = (d / "test_key.pub").read_text(encoding="utf-8").strip().split()
                if len(pub_line) < 2:
                    verify = {"status": "ERROR", "reason": "public key file has invalid format"}
                else:
                    allowed = d / "allowed_signers"
                    allowed.write_text(f"wpq-test-user {pub_line[0]} {pub_line[1]}\n", encoding="ascii")
                    verify = run_command(
                        [str(exe), "-Y", "verify", "-f", str(allowed),
                         "-I", "wpq-test-user", "-n", "wpq-oqs-stack-test",
                         "-s", str(signature_path)],
                        d, env, d, "verify", a.timeout, input_text=msg_text
                    )
            case["verify"] = verify
            case["private_key_created"] = key.is_file()
            case["signature_created"] = signature_path.is_file()
            case["signature_path"] = str(signature_path) if signature_path.is_file() else None
            case["message_sha256"] = sha256(case_message)
            if key.exists():
                key.unlink()
            case["private_key_removed"] = not key.exists()

            case_pass = all(
                case.get(op, {}).get("status") == "PASS"
                for op in ("keygen", "sign", "verify")
            ) and case["private_key_removed"]
            case["case_status"] = "PASS" if case_pass else "FAIL"
            if size == REQUIRED_RESERVE_MIB and not case_pass:
                overall_pass = False
            meta["cases"].append(case)
            print(
                f"{cid}: keygen={kg.get('status')} "
                f"sign={sign.get('status')} verify={verify.get('status')} "
                f"case={case['case_status']}"
            )

    meta["source_executable_sha256_after"] = sha256(src)
    meta["oqs_dll_sha256_after"] = sha256(dll)
    meta["original_artifacts_unchanged"] = (
        meta["source_executable_sha256"] == meta["source_executable_sha256_after"]
        and meta["oqs_dll_sha256"] == meta["oqs_dll_sha256_after"]
    )
    if not meta["original_artifacts_unchanged"]:
        overall_pass = False
    meta["finished_utc"] = dt.datetime.now(dt.timezone.utc).isoformat()
    meta["acceptance_status"] = "PASS" if overall_pass else "FAIL"
    meta["controls_are_non_normative"] = True
    (out / "results.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"RESULTS_JSON={out / 'results.json'}")
    print(f"ACCEPTANCE_STATUS={meta['acceptance_status']}")
    return 0 if overall_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
