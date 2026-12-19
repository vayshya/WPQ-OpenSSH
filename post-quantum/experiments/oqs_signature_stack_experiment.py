#!/usr/bin/env python3
"""Exploratory OQS signature stack sweep. This is NOT a normative acceptance test."""
from __future__ import annotations
import argparse, datetime as dt, json, os, platform, subprocess, sys
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'acceptance'))
import mayo5_stack_acceptance as base

MAYO = ("mayo2", "mayo3", "mayo5", "rsa3072_mayo2",
        "ssh-ecdsa-nistp256-mayo2", "ssh-ecdsa-nistp384-mayo3", "ssh-ecdsa-nistp521-mayo5")
OTHER = ("falcon512", "falcon1024", "slhdsapuresha2128f", "slhdsapuresha2256f",
         "mldsa-44", "mldsa-65", "mldsa-87", "rsa3072_falcon512",
         "rsa3072_slhdsapuresha2128f", "rsa3072_mldsa-44",
         "ssh-ecdsa-nistp256-falcon512", "ssh-ecdsa-nistp521-falcon1024",
         "ssh-ecdsa-nistp256-slhdsapuresha2128f", "ssh-ecdsa-nistp521-slhdsapuresha2256f",
         "ssh-ecdsa-nistp256-mldsa-44", "ssh-ecdsa-nistp384-mldsa-65", "ssh-ecdsa-nistp521-mldsa-87")
NAMESPACE = "wpq-oqs-stack-experiment"

def exercise(exe, alg, bindir, root, mib, timeout, message_text):
    cid = f"stack-{mib}MiB__{alg}"
    d = root / cid
    d.mkdir()
    key, msg, sig = d / "test_key", d / "message.txt", d / "message.txt.sig"
    msg.write_text(message_text, encoding="ascii")
    env = os.environ.copy()
    env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
    reserve, commit, _ = base.pe_stack_info(exe)
    result = {"case_id":cid, "algorithm":alg, "stack_reserve_bytes":reserve,
              "stack_commit_bytes":commit, "classification":"exploratory"}
    try:
        kg = base.run_command([str(exe), "-q", "-t", alg, "-N", "", "-f", str(key)],
                              d, env, d, "keygen", timeout)
        result["keygen"] = kg
        sign = {"status":"NOT RUN", "reason":"key generation failed"}
        verify = {"status":"NOT RUN", "reason":"signing failed"}
        if kg["status"] == "PASS":
            sign = base.run_command([str(exe), "-Y", "sign", "-f", str(key),
                                     "-n", NAMESPACE, str(msg)], d, env, d, "sign", timeout)
        result["sign"] = sign
        if sign["status"] == "PASS" and sig.is_file():
            fields = (d / "test_key.pub").read_text(encoding="utf-8").strip().split()
            if len(fields) >= 2:
                allowed = d / "allowed_signers"
                allowed.write_text(f"wpq-experiment-user {fields[0]} {fields[1]}\n", encoding="ascii")
                verify = base.run_command([str(exe), "-Y", "verify", "-f", str(allowed),
                    "-I", "wpq-experiment-user", "-n", NAMESPACE, "-s", str(sig)],
                    d, env, d, "verify", timeout, input_text=message_text)
            else:
                verify = {"status":"ERROR", "reason":"invalid public key file"}
        result["verify"] = verify
        result["signature_created"] = sig.is_file()
        result["message_sha256"] = base.sha256(msg)
    finally:
        if key.exists():
            key.unlink()
    result["private_key_removed"] = not key.exists()
    result["case_status"] = ("PASS" if all(result.get(x,{}).get("status")=="PASS"
        for x in ("keygen","sign","verify")) and result["private_key_removed"] else "FAIL")
    print(f"{cid}: keygen={result['keygen']['status']} sign={result['sign']['status']} "
          f"verify={result['verify']['status']} case={result['case_status']}", flush=True)
    return result

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--group", choices=("mayo","other","all"), default="all")
    ap.add_argument("--timeout", type=int, default=180)
    a = ap.parse_args()
    repo = a.repo.resolve()
    bindir = repo / "bin" / "x64" / "Release"
    src, dll = bindir / "ssh-keygen.exe", bindir / "oqs.dll"
    cfg = repo / "contrib/win32/openssh/vcpkg_installed/x64-clang/include/oqs/oqsconfig.h"
    if not src.is_file() or not dll.is_file() or not cfg.is_file():
        raise SystemExit(f"missing executable, oqs.dll or oqsconfig.h: {src}, {dll}, {cfg}")
    reserve, commit, _ = base.pe_stack_info(src)
    if reserve != 1024*1024:
        raise SystemExit(f"expected original 1 MiB reserve, got {reserve}")
    out = a.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    algorithms = (list(MAYO) if a.group in ("mayo","all") else []) + (list(OTHER) if a.group in ("other","all") else [])
    cfgtext = cfg.read_text(encoding="utf-8")
    meta = {
        "classification":"exploratory-only-not-acceptance", "started_utc":dt.datetime.now(dt.timezone.utc).isoformat(),
        "host":platform.node(), "platform":platform.platform(), "python":sys.version, "repo":str(repo),
        "git_head":subprocess.run(["git","-C",str(repo),"rev-parse","HEAD"],capture_output=True,text=True).stdout.strip(),
        "group":a.group, "algorithms":algorithms,
        "mayo1":"Enabled in liboqs configuration but absent from ssh-keygen key-type table; not exposed for this integration test",
        "source_executable_sha256":base.sha256(src), "oqs_dll_sha256":base.sha256(dll),
        "oqs_config_sha256":base.sha256(cfg),
        "enabled_oqs_signature_macros":[line.split()[1] for line in cfgtext.splitlines()
            if line.startswith("#define OQS_ENABLE_SIG_") and line.endswith(" 1")],
        "base_stack_reserve_bytes":reserve, "base_stack_commit_bytes":commit,
        "controls_policy":"Test 1 MiB first; run 2/4/8 MiB only when any operation fails at 1 MiB.",
        "cases":[]
    }
    message_text = "WPQ-OpenSSH OQS stack experiment payload v1\n"
    try:
        for alg in algorithms:
            ar = out / alg
            ar.mkdir()
            exe = ar / "ssh-keygen-1MiB.exe"
            base.set_stack_reserve(src, exe, 1)
            first = exercise(exe, alg, bindir, ar, 1, a.timeout, message_text)
            meta["cases"].append(first)
            if first["case_status"] != "PASS":
                for mib in (2,4,8):
                    exe = ar / f"ssh-keygen-{mib}MiB.exe"
                    base.set_stack_reserve(src, exe, mib)
                    meta["cases"].append(exercise(exe, alg, bindir, ar, mib, a.timeout, message_text))
        meta["source_executable_sha256_after"] = base.sha256(src)
        meta["oqs_dll_sha256_after"] = base.sha256(dll)
        meta["original_artifacts_unchanged"] = (meta["source_executable_sha256"]==meta["source_executable_sha256_after"]
            and meta["oqs_dll_sha256"]==meta["oqs_dll_sha256_after"])
        meta["finished_utc"] = dt.datetime.now(dt.timezone.utc).isoformat()
        meta["harness_status"] = "COMPLETED" if meta["original_artifacts_unchanged"] else "ERROR"
        (out/"results.json").write_text(json.dumps(meta,indent=2),encoding="utf-8")
        print(f"RESULTS_JSON={out/'results.json'}")
        print(f"HARNESS_STATUS={meta['harness_status']}")
        return 0 if meta["harness_status"]=="COMPLETED" else 2
    except Exception as e:
        meta["fatal_error"] = repr(e)
        meta["finished_utc"] = dt.datetime.now(dt.timezone.utc).isoformat()
        meta["harness_status"] = "ERROR"
        (out/"results.json").write_text(json.dumps(meta,indent=2),encoding="utf-8")
        raise

if __name__ == "__main__":
    raise SystemExit(main())
