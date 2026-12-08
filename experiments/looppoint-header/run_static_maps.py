#!/usr/bin/env python3
"""Generate fresh static mark/filter candidates for a SPLASH-2 map library."""
import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PIPELINE = Path("/nfs/home/zhengzhongqiang/WorkL3Prefetch/looppoint-experiments/20261118-splash2-riscv-test")
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(PIPELINE))
from audit_barrier_markers import audit as audit_barriers
from static_filter_map import build_static_filter_map
from static_mark_map import build_mark_map, sha256
from splash2_pipeline import (basic_block_ranges, find_roi_boundaries,
                              parse_nm_symbols, parse_objdump)


def _load_legacy_ranges(path):
    result = []
    for line_no, line in enumerate(Path(path).read_text().splitlines(), 1):
        fields = line.split()
        if not fields or fields[0].startswith("#"):
            continue
        if len(fields) != 2:
            raise ValueError(f"invalid legacy range at {path}:{line_no}")
        result.append((fields[0], fields[1]))
    return result


def _write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")



def derive_runtime_artifacts(workload, binary, binary_hash, symbols_text, disassembly_text):
    """Create QEMU ROI/basic-block inputs directly from the final ELF."""
    instructions = parse_objdump(disassembly_text)
    symbols = parse_nm_symbols(symbols_text)
    if not instructions or not symbols:
        raise ValueError("ELF disassembly/symbol table is empty")
    roi_begin, roi_end = find_roi_boundaries(instructions, symbols)
    ranges = basic_block_ranges(instructions, symbols)
    app_begin = min(row.pc for row in instructions)
    app_end = max(row.pc + row.size for row in instructions)
    summary = {
        "status": "PASS", "workload": workload, "binary": str(Path(binary).resolve()),
        "binary_sha256": binary_hash, "harts": 2,
        "app_begin": f"0x{app_begin:x}", "app_end": f"0x{app_end:x}",
        "roi_begin": f"0x{roi_begin:x}", "roi_begin_policy": "return PC after __parsec_roi_begin call",
        "roi_end": f"0x{roi_end:x}", "roi_end_policy": "call PC before __parsec_roi_end",
        "static_instruction_count": len(instructions),
        "basic_block_count": len(ranges),
        "map_derivation": "final ELF nm/objdump; no historical map input",
    }
    return summary, ranges

def generate_workload(map_dir, source_dir, rules, output_dir, workload=None):
    source_dir, output_dir = Path(source_dir), Path(output_dir)
    map_dir = Path(map_dir) if map_dir else None
    summary = json.loads((map_dir / "map-summary.json").read_text()) if map_dir else {}
    workload = workload or summary.get("workload") or source_dir.name
    binary = Path(summary["binary"]) if summary else (
        source_dir / "build/rv64/profiling/bin" / workload)
    if not binary.is_file():
        raise FileNotFoundError(f"profiling ELF not found: {binary}")
    binary_hash = sha256(binary)
    if summary.get("binary_sha256") and summary["binary_sha256"] != binary_hash:
        raise ValueError(f"ELF/map hash mismatch for {binary}")

    inputs_dir = output_dir / "static-inputs"
    inputs_dir.mkdir(parents=True, exist_ok=True)
    if map_dir:
        disassembly = (map_dir / "disassembly.txt").read_text()
        symbols = (map_dir / "symbols.nm").read_text()
    else:
        disassembly = subprocess.check_output(
            ["riscv64-linux-gnu-objdump", "-d", str(binary)], text=True)
        symbols = subprocess.check_output(
            ["riscv64-linux-gnu-nm", "-S", "-n", "--defined-only", str(binary)], text=True)
    source_disassembly = subprocess.check_output(
        ["riscv64-linux-gnu-objdump", "-dl", str(binary)], text=True)
    disassembly_path = inputs_dir / "disassembly.txt"
    symbols_path = inputs_dir / "symbols.nm"
    source_disassembly_path = inputs_dir / "source-disassembly.txt"
    disassembly_path.write_text(disassembly)
    symbols_path.write_text(symbols)
    source_disassembly_path.write_text(source_disassembly)

    # Historical headers and ranges are optional comparison inputs only.
    headers = None
    if summary:
        headers = {"binary_sha256": binary_hash,
                   "loop_headers": summary.get("loop_headers", [])}
    barriers = audit_barriers(binary, source_dir, output_dir / "barrier-audit")
    build_manifest_path = source_dir.parents[1] / "build-evidence" / workload / "manifest.json"
    build_evidence = None
    if build_manifest_path.exists():
        build_evidence = json.loads(build_manifest_path.read_text())
        if build_evidence["binary_sha256"] != binary_hash:
            raise ValueError("compiler evidence/final ELF hash mismatch")
        from static_mark_map import _parse_disassembly
        parsed = _parse_disassembly(disassembly)
        operations = {row["symbol"]: row for row in build_evidence["operations"]}
        returns = []
        for ins in parsed:
            if ins["target_name"] in operations and ins["mnemonic"] in {"jal", "call"}:
                returns.append({"return_pc": hex(ins["pc"] + ins["size"]),
                    "call_pc": hex(ins["pc"]), "operation": ins["target_name"],
                    "source": "source-contract+GCC+ELF", "runtime_validation_required": True})
        barriers = {"binary_sha256": binary_hash, "markers": returns,
                    "status": "COMPILER_OPERATION_RETURN_CANDIDATES"}
        _write_json(output_dir / "compiler-evidence.json", build_evidence)
    runtime_summary, block_ranges = derive_runtime_artifacts(
        workload, binary, binary_hash, symbols, disassembly)
    _write_json(output_dir / "map-summary.json", runtime_summary)
    (output_dir / "static-blocks.tsv").write_text(
        "".join(f"0x{begin:x}\t0x{end:x}\t{count}\n"
                for begin, end, count in block_ranges))
    marks = build_mark_map(binary=str(binary.resolve()), binary_sha256=binary_hash,
                           headers=headers, barriers=barriers,
                           disassembly=disassembly)
    legacy = _load_legacy_ranges(map_dir / "sync-ranges.tsv") if map_dir and (map_dir / "sync-ranges.tsv").exists() else []
    filters = build_static_filter_map(binary=str(binary.resolve()),
                                      binary_sha256=binary_hash, rules=rules,
                                      symbols_text=symbols,
                                      disassembly_text=disassembly,
                                      legacy_ranges=legacy,
                                      source_disassembly=source_disassembly,
                                      source_root=source_dir)
    _write_json(output_dir / "static-mark-map.json", marks)
    _write_json(output_dir / "static-filter-candidates.json", filters)
    if build_evidence:
        op_ranges = {}
        for row in filters["candidates"]:
            if row["label"] == "SYNC_HELPER":
                key = (row["begin"], row["end"])
                names = row["evidence"].get("symbols", [])
                op_ranges[key] = 2 if any(n.startswith("__lp_sync_barrier_") for n in names) else 1
        (output_dir / "sync-operations.tsv").write_text("".join(
            f"{begin}\t{end}\t{kind}\n" for (begin,end),kind in sorted(op_ranges.items())))
    (output_dir / "static-filter-ranges.tsv").write_text(
        "".join(f"{begin}\t{end}\n" for begin, end in filters["proposed_filter_ranges"]))
    manifest = {
        "schema_version": 1,
        "workload": workload,
        "binary": str(binary.resolve()),
        "binary_sha256": binary_hash,
        "loophead_source": "elf-cfg-natural-loop",
        "runtime_map_source": "final-elf-derived-roi-and-basic-blocks",
        "runtime_map_summary": str((output_dir / "map-summary.json").resolve()),
        "runtime_static_blocks": str((output_dir / "static-blocks.tsv").resolve()),
        "historical_map_used_for_loophead_generation": False,
        "optional_historical_map": str(map_dir.resolve()) if map_dir else None,
        "map_summary_sha256": sha256(map_dir / "map-summary.json") if map_dir else None,
        "symbols_sha256": sha256(symbols_path),
        "disassembly_sha256": sha256(disassembly_path),
        "symbols_path": str(symbols_path.resolve()),
        "disassembly_path": str(disassembly_path.resolve()),
        "legacy_sync_ranges_sha256": sha256(map_dir / "sync-ranges.tsv") if map_dir and (map_dir / "sync-ranges.tsv").exists() else None,
        "loop_headers_discovered_from_elf": sum(row["type"] == "LOOP_HEAD" for row in marks["candidates"]),
        "unresolved_cfg_count": sum(row.get("kind") == "CFG_INDIRECT_CONTROL_FLOW_UNRESOLVED" for row in marks["unresolved"]),
        "rules_sha256": hashlib.sha256(json.dumps(rules, sort_keys=True).encode()).hexdigest(),
        "mark_candidate_count": len(marks["candidates"]),
        "mark_unresolved_count": len(marks["unresolved"]),
        "filter_candidate_count": len(filters["candidates"]),
        "proposed_filter_range_count": len(filters["proposed_filter_ranges"]),
        "filter_unresolved_count": len(filters["unresolved"]),
        "ai_review": "NOT_RUN",
        "dynamic_validation": "NOT_RUN",
    }
    _write_json(output_dir / "manifest.json", manifest)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--maps-root", type=Path,
                        help="optional historical map root; loophead generation does not depend on it")
    parser.add_argument("--source-root", type=Path, default=PIPELINE / "source")
    parser.add_argument("--rules", type=Path, default=HERE / "map_rules.json")
    parser.add_argument("--output-root", type=Path, required=True,
                        help="must be a fresh output directory")
    parser.add_argument("--workload", action="append", default=[])
    args = parser.parse_args()
    if args.output_root.exists() and any(args.output_root.iterdir()):
        raise FileExistsError(f"output root is not fresh: {args.output_root}")
    args.output_root.mkdir(parents=True, exist_ok=True)
    rules = json.loads(args.rules.read_text())
    if args.maps_root:
        map_dirs = {path.name: path.parent for path in args.maps_root.glob("*/map-summary.json")}
        workloads = args.workload or sorted(map_dirs)
    else:
        workloads = args.workload or sorted(
            path.name for path in args.source_root.iterdir()
            if (path / "build/rv64/profiling/bin" / path.name).is_file())
        map_dirs = {}
    if not workloads:
        raise ValueError("no workloads selected or discoverable")
    reports = []
    for workload in workloads:
        map_dir = map_dirs.get(workload)
        report = generate_workload(map_dir, args.source_root / workload,
                                   rules, args.output_root / workload, workload=workload)
        reports.append(report)
        print(workload, report["mark_candidate_count"],
              report["proposed_filter_range_count"], flush=True)
    batch = {"schema_version": 1, "workloads": len(reports),
             "reports": reports, "status": "STATIC_MAPS_GENERATED"}
    _write_json(args.output_root / "batch-static-maps.json", batch)
    print(json.dumps({"status": batch["status"], "workloads": len(reports)}, indent=2))


if __name__ == "__main__":
    main()
