#!/usr/bin/env python3
"""
HyperGate Project Promotion & Export Engine
===========================================
Lifts HyperGate from the monorepo incubator (0_Projects/HyperGate/) into a pristine,
independent, production-grade standalone open-source repository.

Features:
- Pure Python standard library (zero external dependencies).
- Filters out incubator scaffolding (review_consensus_sentinel.py, bridges/, scratch/).
- Normalizes paths in USAGE.md and README.md.
- Runs full regression & circuit breaker test suites in the target export directory.
- Initializes a pristine Git repository with main branch, commit, and version tag (v0.1.0).
"""

import sys
import os
import shutil
import subprocess
import argparse

INCUBATOR_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKSPACE_ROOT = os.path.dirname(os.path.dirname(INCUBATOR_ROOT))
ROOT_WORKFLOW = os.path.join(WORKSPACE_ROOT, ".github", "workflows", "hypergate_release.yml")

EXCLUDE_NAMES = {
    "__pycache__",
    ".DS_Store",
    "review_consensus_sentinel.py",
    "promote_to_standalone.py",
    "bridges",
    "target",
    "Cargo.lock",
}

def copy_tree_filtered(src_dir: str, dst_dir: str):
    os.makedirs(dst_dir, exist_ok=True)
    for entry in os.listdir(src_dir):
        if entry in EXCLUDE_NAMES or entry.endswith(".pyc"):
            continue
        s_path = os.path.join(src_dir, entry)
        d_path = os.path.join(dst_dir, entry)
        if os.path.isdir(s_path):
            copy_tree_filtered(s_path, d_path)
        else:
            shutil.copy2(s_path, d_path)

def normalize_text_file(file_path: str, replacements: list):
    if not os.path.exists(file_path):
        return
    with open(file_path, "r", encoding="utf-8") as f:
        content = f.read()
    for old, new in replacements:
        content = content.replace(old, new)
    with open(file_path, "w", encoding="utf-8") as f:
        f.write(content)

def main():
    parser = argparse.ArgumentParser(description="Promote HyperGate to a standalone open-source repository.")
    parser.add_argument(
        "--dest",
        default=os.path.abspath(os.path.join(WORKSPACE_ROOT, "dist_promoted", "HyperGate")),
        help="Target destination directory for standalone repository (default: dist_promoted/HyperGate)"
    )
    parser.add_argument("--git-name", help="Git user.name for standalone repository commit")
    parser.add_argument("--git-email", help="Git user.email for standalone repository commit")
    parser.add_argument(
        "--remote",
        default="git@github.com:creativeuncommons/HyperGate.git",
        help="Remote Git repository URL (default: git@github.com:creativeuncommons/HyperGate.git)"
    )
    parser.add_argument("--no-git", action="store_true", help="Skip git repository initialization")
    parser.add_argument("--no-test", action="store_true", help="Skip running test suites in exported destination")
    parser.add_argument("--skip-byzantine-gate", action="store_true", help="Emergency override: skip mandatory Tri-Mode Byzantine Consensus Gate (disallowed for public/major/minor releases)")

    args = parser.parse_args()
    dest = os.path.abspath(args.dest)

    print(f"🚀 Promoting HyperGate to standalone repository -> {dest}\n")

    # Step 1: Clean destination
    if os.path.exists(dest):
        print(f"🧹 Clearing existing target directory: {dest}")
        shutil.rmtree(dest)
    os.makedirs(dest, exist_ok=True)

    # Step 2: Copy core files & subdirectories
    print("📦 Copying HyperGate core source trees...")
    copy_tree_filtered(INCUBATOR_ROOT, dest)

    # Step 3: Normalize paths in documentation
    print("📝 Normalizing documentation links and paths...")
    dest_usage = os.path.join(dest, "USAGE.md")
    normalize_text_file(dest_usage, [
        ("0_Projects/HyperGate/", ""),
        ("(working directory: 0_Projects/HyperGate/)", "(working directory: repository root)"),
    ])

    dest_readme = os.path.join(dest, "README.md")
    normalize_text_file(dest_readme, [
        ("0_Projects/HyperGate/", "")
    ])

    # Step 3.5: Stage standalone GitHub Actions workflow
    print("⚙️ Staging .github/workflows/release.yml...")
    dest_workflow_dir = os.path.join(dest, ".github", "workflows")
    os.makedirs(dest_workflow_dir, exist_ok=True)
    dest_workflow = os.path.join(dest_workflow_dir, "release.yml")
    if os.path.exists(ROOT_WORKFLOW):
        shutil.copy2(ROOT_WORKFLOW, dest_workflow)
        normalize_text_file(dest_workflow, [
            ("0_Projects/HyperGate/", ""),
        ])

    # Step 4: Verify exported repository in isolation
    if not args.no_test:
        print("\n🧪 Running verification test suites in standalone export...")
        cost_test = os.path.join(dest, "tests", "test_cost_accounting.py")
        res1 = subprocess.run([sys.executable, cost_test], cwd=dest, capture_output=True, text=True)
        if res1.returncode == 0:
            print("  ✅ Cost Accounting Test Suite: PASSED")
        else:
            print(f"  ❌ Cost Accounting test failure:\n{res1.stdout}\n{res1.stderr}")
            sys.exit(1)

        cb_test = os.path.join(dest, "tests", "test_circuit_breaker.py")
        res2 = subprocess.run([sys.executable, cb_test], cwd=dest, capture_output=True, text=True)
        if res2.returncode == 0:
            print("  ✅ Circuit-Breaker Kill-Switch Suite: PASSED")
        else:
            print(f"  ❌ Circuit-Breaker test failure:\n{res2.stdout}\n{res2.stderr}")
            sys.exit(1)

        tool_test = os.path.join(dest, "tests", "test_tool_pruner_and_gateway.py")
        if os.path.exists(tool_test):
            res3 = subprocess.run([sys.executable, tool_test], cwd=dest, capture_output=True, text=True)
            if res3.returncode == 0:
                print("  ✅ Tool Pruner & Gateway Suite: PASSED")
            else:
                print(f"  ❌ Tool Pruner test failure:\n{res3.stdout}\n{res3.stderr}")
                sys.exit(1)

        bench_test = os.path.join(dest, "tests", "test_tool_discovery_benchmark.py")
        if os.path.exists(bench_test):
            res4 = subprocess.run([sys.executable, bench_test], cwd=dest, capture_output=True, text=True)
            if res4.returncode == 0:
                print("  ✅ Tool Discovery Benchmark Suite: PASSED (<1.0 ms Invariant Verified)")
            else:
                print(f"  ❌ Tool Discovery Benchmark failure:\n{res4.stdout}\n{res4.stderr}")
                sys.exit(1)

    # Step 4.5: Mandatory Tri-Mode Byzantine Consensus Gate Check
    if not args.skip_byzantine_gate:
        print("\n🏛️  Running Mandatory Tri-Mode Byzantine Consensus Gate (Code, Doc, UX)...")
        sentinel_path = os.path.join(INCUBATOR_ROOT, "review_consensus_sentinel.py")
        audits = [
            ("code", os.path.join(INCUBATOR_ROOT, "hypergate-py", "hypergate.py"), "HyperGate Core Python Router"),
            ("doc", os.path.join(INCUBATOR_ROOT, "USAGE.md"), "HyperGate USAGE Manual"),
            ("ux", os.path.join(INCUBATOR_ROOT, "hypergate-py", "hypergate.py"), "HyperGate CLI Ergonomics & REPL"),
        ]
        for mode, target, title in audits:
            print(f"  🔍 Auditing Mode {mode.upper()}: {title}...")
            res = subprocess.run(
                [sys.executable, sentinel_path, target, "--mode", mode, "--title", title],
                cwd=INCUBATOR_ROOT,
                capture_output=True,
                text=True
            )
            if res.returncode != 0:
                print(f"  ❌ BYZANTINE GATE REJECTED on Mode {mode.upper()}:\n{res.stdout}\n{res.stderr}")
                print(f"\n🛑 Standalone Promotion Aborted: HyperGate failed Mode {mode.upper()} Byzantine Consensus.")
                sys.exit(1)
            print(f"  ✅ Mode {mode.upper()} Approved by Byzantine Council.")
        print("  🎉 All 3 Byzantine Review Modes APPROVED (Code, Doc, UX).")
    else:
        print("\n⚠️ WARNING: Tri-Mode Byzantine Consensus Gate skipped via --skip-byzantine-gate flag.")

    # Step 5: Git Initialization
    if not args.no_git:
        print("\n🌱 Initializing pristine Git repository...")
        subprocess.run(["git", "init", "-b", "main"], cwd=dest, check=True, capture_output=True)

        if args.git_name:
            subprocess.run(["git", "config", "user.name", args.git_name], cwd=dest, check=True)
        if args.git_email:
            subprocess.run(["git", "config", "user.email", args.git_email], cwd=dest, check=True)

        subprocess.run(["git", "add", "."], cwd=dest, check=True)
        commit_cmd = ["git", "commit", "-m", "feat: initial open-source release of HyperGate (v0.1.0)"]
        subprocess.run(commit_cmd, cwd=dest, check=True, capture_output=True)
        subprocess.run(["git", "tag", "v0.1.0"], cwd=dest, check=True)

        if args.remote:
            subprocess.run(["git", "remote", "add", "origin", args.remote], cwd=dest, check=True)
            print(f"  ✅ Configured remote origin: {args.remote}")

        print("  ✅ Pristine Git repository initialized with commit & tag v0.1.0.")

    print("\n" + "=" * 60)
    print("🎉 HyperGate STANDALONE PROMOTION COMPLETE")
    print("=" * 60)
    print(f"Export Location: {dest}")
    print("\nNext steps to publish:")
    print("  To sync all projects automatically via token:")
    print("    python3 scripts/sync_all_creativeuncommons.py")
    print(f"\n  Or manually push via SSH (requires org invite):")
    print(f"    cd {dest} && git push -u origin main && git push origin v0.1.0")
    print("  See CREATIVEUNCOMMONS_SYNC_GUIDE.md for complete credentials overview.")
    print("=" * 60)

if __name__ == "__main__":
    main()
