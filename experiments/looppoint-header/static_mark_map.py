#!/usr/bin/env python3
"""Combine static loop, barrier, fork, and join evidence into a mark map.

This tool emits static candidates only. It does not classify cross-run
stability and does not treat a lone pthread_join call as team completion.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path


DIRECTIVE = re.compile(r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{4,8}))\s+(.+?)\s*$")
LABEL = re.compile(r"^\s*([0-9a-fA-F]+)\s+<([^>]+)>:\s*$")
TARGET = re.compile(r"\b([0-9a-fA-F]+)\s+<([^>]+)>")
CREATE_NAMES = {"pthread_create", "__pthread_create", "__pthread_create_2_1"}
JOIN_NAMES = {"pthread_join", "__pthread_join", "___pthread_join"}
CONDITIONAL_BRANCHES = {
    "beq", "bne", "blt", "bge", "bltu", "bgeu", "c.beqz", "c.bnez",
    "beqz", "bnez", "bltz", "bgez", "blez", "bgtz",
}


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _pc(value, field):
    try:
        result = int(value, 16) if isinstance(value, str) else int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid {field}: {value!r}") from exc
    if result < 0:
        raise ValueError(f"negative {field}: {value!r}")
    return result


def _format_pc(value):
    return f"0x{value:x}"


def _parse_disassembly(text):
    instructions = []
    current_function = None
    for line in text.splitlines():
        label = LABEL.match(line)
        if label:
            current_function = label.group(2).split("+", 1)[0]
            continue
        match = DIRECTIVE.match(line)
        if not match:
            continue
        pc = int(match.group(1), 16)
        encoding = match.group(2)
        fields = match.group(3).split(None, 1)
        if not fields:
            continue
        mnemonic = fields[0].lower()
        operands = fields[1] if len(fields) > 1 else ""
        target = TARGET.search(operands)
        instructions.append({
            "pc": pc,
            "size": len(encoding) // 2,
            "opcode": int(encoding, 16),
            "mnemonic": mnemonic,
            "operands": operands,
            "target_pc": int(target.group(1), 16) if target else None,
            "target_name": target.group(2).split("+", 1)[0] if target else None,
            "function": current_function,
            "source_line": line.rstrip(),
        })
    return instructions


def discover_loop_headers(disassembly):
    """Discover natural-loop headers from ELF disassembly using CFG dominance.

    The analysis is intraprocedural and instruction-level. Indirect jumps are
    recorded as unresolved coverage; they are never guessed as loop edges.
    """
    instructions = _parse_disassembly(disassembly)
    functions = {}
    for ins in instructions:
        if ins["function"]:
            functions.setdefault(ins["function"], []).append(ins)

    headers = {}
    unresolved = []
    for function, rows in sorted(functions.items()):
        rows.sort(key=lambda item: item["pc"])
        by_pc = {row["pc"]: row for row in rows}
        pcs = set(by_pc)
        successors = {pc: set() for pc in pcs}
        predecessors = {pc: set() for pc in pcs}
        rejected = None
        for ins in rows:
            pc, next_pc = ins["pc"], ins["pc"] + ins["size"]
            op = ins["opcode"]
            fallthrough = {next_pc} & pcs
            if op & 3 == 3:
                opcode, rd, rs1 = op & 0x7f, (op >> 7) & 31, (op >> 15) & 31
                if opcode == 0x63:  # conditional branch
                    if ins["target_pc"] is None:
                        rejected = (pc, ins["source_line"])
                        break
                    successors[pc] = fallthrough | ({ins["target_pc"]} & pcs)
                elif opcode == 0x6f:  # jal: call or direct jump
                    if rd in (1, 5):
                        successors[pc] = fallthrough
                    elif ins["target_pc"] is None:
                        rejected = (pc, ins["source_line"])
                        break
                    else:
                        successors[pc] = {ins["target_pc"]} & pcs
                elif opcode == 0x67:  # jalr: call, return, or unknown jump
                    if rd in (1, 5):
                        successors[pc] = fallthrough
                    elif rd == 0 and rs1 in (1, 5) and (op >> 20) == 0:
                        successors[pc] = set()
                    else:
                        rejected = (pc, ins["source_line"])
                        break
                else:
                    successors[pc] = fallthrough
            else:
                quadrant, funct = op & 3, (op >> 13) & 7
                if quadrant == 1 and funct == 5:  # c.j
                    if ins["target_pc"] is None:
                        rejected = (pc, ins["source_line"])
                        break
                    successors[pc] = {ins["target_pc"]} & pcs
                elif quadrant == 1 and funct in (6, 7):  # c.beqz/c.bnez
                    if ins["target_pc"] is None:
                        rejected = (pc, ins["source_line"])
                        break
                    successors[pc] = fallthrough | ({ins["target_pc"]} & pcs)
                elif quadrant == 2 and funct == 4 and op & 0x7c == 0:
                    rs1 = (op >> 7) & 31
                    if op & 0x1000:
                        successors[pc] = fallthrough if rs1 else set()
                    elif rs1 in (1, 5):
                        successors[pc] = set()
                    else:
                        rejected = (pc, ins["source_line"])
                        break
                else:
                    successors[pc] = fallthrough
        if rejected:
            pc, assembly = rejected
            unresolved.append({"kind": "CFG_INDIRECT_CONTROL_FLOW_UNRESOLVED",
                               "evidence": {"function": function, "pc": _format_pc(pc),
                                            "assembly": assembly,
                                            "policy": "function rejected from loop inference"}})
            continue

        for source, targets in successors.items():
            for target in targets:
                predecessors[target].add(source)
        entry = rows[0]["pc"]
        reachable, stack = set(), [entry]
        while stack:
            node = stack.pop()
            if node in reachable:
                continue
            reachable.add(node)
            stack.extend(successors[node] - reachable)
        if not reachable:
            continue
        dominators = {node: ({node} if node == entry else set(reachable))
                      for node in reachable}
        changed = True
        while changed:
            changed = False
            for node in sorted(reachable - {entry}):
                preds = predecessors[node] & reachable
                common = set.intersection(*(dominators[pred] for pred in preds)) if preds else set()
                updated = {node} | common
                if updated != dominators[node]:
                    dominators[node] = updated
                    changed = True
        for source in sorted(reachable):
            for target in successors[source]:
                if target in dominators[source]:
                    headers.setdefault(target, {"function": function,
                                                "backedge_sources": []})
                    headers[target]["backedge_sources"].append(source)

    results = [{"header_pc": _format_pc(pc), "function": data["function"],
                "backedge_sources": [_format_pc(x) for x in sorted(set(data["backedge_sources"]))],
                "dominates_latch": True,
                "evidence": {"source": "elf-cfg-natural-loop",
                             "algorithm": "intraprocedural instruction CFG; backedge target dominates source"}}
               for pc, data in sorted(headers.items())]
    return results, unresolved


def _is_application_function(name, runtime_prefixes):
    return bool(name) and not name.startswith(runtime_prefixes)


def _call_sites(instructions, target_names, runtime_prefixes):
    return [ins for ins in instructions
            if ins["target_name"] in target_names
            and _is_application_function(ins["function"], runtime_prefixes)]


def _join_loop_exit(join_call, instructions):
    """Return the first instruction after a conditional loop containing join."""
    candidates = []
    for branch in instructions:
        target = branch["target_pc"]
        if (branch["function"] != join_call["function"]
                or branch["mnemonic"] not in CONDITIONAL_BRANCHES
                or target is None
                or target > join_call["pc"]
                or branch["pc"] <= join_call["pc"]):
            continue
        candidates.append(branch)
    if not candidates:
        return None
    branch = min(candidates, key=lambda row: (row["pc"] - row["target_pc"], row["pc"]))
    return branch, branch["pc"] + branch["size"]


def _fork_loop_exit(create_call, instructions):
    candidates = []
    for branch in instructions:
        target = branch["target_pc"]
        if (branch["function"] != create_call["function"]
                or branch["mnemonic"] not in CONDITIONAL_BRANCHES
                or target is None or target > create_call["pc"]
                or branch["pc"] <= create_call["pc"]):
            continue
        candidates.append(branch)
    if not candidates:
        return None
    branch = min(candidates, key=lambda row: (row["pc"] - row["target_pc"], row["pc"]))
    return branch, branch["pc"] + branch["size"]


def _normalize_header(row):
    if isinstance(row, (str, int)):
        pc = _pc(row, "header PC")
        return {"pc": pc, "evidence": {"source": "header-map"}}
    if not isinstance(row, dict):
        raise ValueError("loop header record must be a PC or object")
    value = row.get("header_pc", row.get("pc"))
    pc = _pc(value, "header PC")
    return {"pc": pc, "evidence": {**row.get("evidence", {"source": "header-map"}),
            **{k:row[k] for k in ("function","backedge_sources","dominates_latch") if k in row}}}


def build_mark_map(*, binary, binary_sha256, headers, barriers, disassembly,
                   runtime_prefixes=("__", "pthread_", "___")):
    """Build a deterministic candidate map from independently audited inputs."""
    if not re.fullmatch(r"[0-9a-f]{64}", str(binary_sha256)):
        raise ValueError("binary_sha256 must be a lowercase SHA256 hex digest")
    if headers and headers.get("binary_sha256") not in (None, binary_sha256):
        raise ValueError("header map ELF hash mismatch")
    if barriers.get("binary_sha256") != binary_sha256:
        raise ValueError("barrier map ELF hash mismatch")

    candidates = []
    unresolved = []
    seen = set()

    def add(kind, pc, trigger, evidence):
        pc = _pc(pc, "candidate PC")
        key = (kind, pc, trigger)
        if key in seen:
            existing = next(row for row in candidates
                            if (row["type"], _pc(row["pc"], "candidate PC"), row["trigger"]) == key)
            prior = existing["evidence"]
            if isinstance(prior, dict) and isinstance(evidence, dict):
                sources = prior.setdefault("merged_evidence", [dict(prior)])
                if evidence not in sources:
                    sources.append(evidence)
            elif evidence != prior:
                existing["evidence"] = {"merged_evidence": [prior, evidence]}
            return
        seen.add(key)
        candidates.append({"type": kind, "pc": _format_pc(pc),
                           "trigger": trigger, "evidence": evidence})

    auto_loop_rows, cfg_unresolved = discover_loop_headers(disassembly)
    unresolved.extend(cfg_unresolved)
    loop_rows = list(auto_loop_rows)
    if headers:
        # Historical data is optional cross-check evidence, not a generation seed.
        historical_rows = headers.get("loop_headers", headers.get("headers", []))
        for row in historical_rows:
            normalized = _normalize_header(row)
            normalized["evidence"]["source"] = "historical-map-cross-check"
            # Historical rows are retained only as comparison evidence.
            # They cannot add a loop absent from the current ELF CFG.
            pass
    for row in loop_rows:
        header = _normalize_header(row)
        evidence = header["evidence"]
        if isinstance(row, dict) and row.get("dominates_latch") is False:
            unresolved.append({"kind": "LOOP_STRUCTURE_NOT_PROVEN", "evidence": evidence})
            continue
        add("LOOP_HEAD", header["pc"], "before_instruction", evidence)

    barrier_markers = barriers.get("markers", [])
    if not isinstance(barrier_markers, list):
        raise ValueError("barrier markers must be a list")
    for marker in barrier_markers:
        if not isinstance(marker, dict):
            raise ValueError("barrier marker must be an object")
        pc = marker.get("return_pc", marker.get("pc"))
        add("BARRIER_COMPLETE", pc, "after_all_harts_observe_generation",
            {"source": "barrier-audit", **marker})

    instructions = _parse_disassembly(disassembly)
    create_calls = _call_sites(instructions, CREATE_NAMES, runtime_prefixes)
    join_calls = _call_sites(instructions, JOIN_NAMES, runtime_prefixes)

    by_function = {}
    for call in create_calls:
        by_function.setdefault(call["function"], []).append(call)
    for function, calls in sorted(by_function.items()):
        call = min(calls, key=lambda row: row["pc"])
        add("TEAM_FORK_BEGIN", call["pc"], "before_create_call",
            {"source": "final-elf-direct-call", "function": function,
             "call_pc": _format_pc(call["pc"]), "callee": call["target_name"],
             "assembly": call["source_line"],
             "qualification": "first observed direct pthread_create call site in function; team completion is not implied"})
        fork_exit = _fork_loop_exit(call, instructions)
        if fork_exit is not None:
            branch, exit_pc = fork_exit
            add("TEAM_FORK_READY", exit_pc, "after_team_create_loop_exit",
                {"source": "final-elf-fork-loop-structure", "function": function,
                 "call_pc": _format_pc(call["pc"]), "callee": call["target_name"],
                 "loop_header_pc": _format_pc(branch["target_pc"]),
                 "loop_latch_pc": _format_pc(branch["pc"]),
                 "assembly": branch["source_line"],
                 "qualification": "structural candidate only: loop exits after pthread_create; dynamic stable event and team-completion semantics are required before W use"})

    if not join_calls:
        unresolved.append({"kind": "NO_STATIC_JOIN_CALL", "evidence": {"source": "final-elf-disassembly"}})
    for join_call in join_calls:
        loop_exit = _join_loop_exit(join_call, instructions)
        base_evidence = {"source": "final-elf-disassembly",
                         "function": join_call["function"],
                         "call_pc": _format_pc(join_call["pc"]),
                         "callee": join_call["target_name"],
                         "assembly": join_call["source_line"]}
        if loop_exit is None:
            unresolved.append({"kind": "JOIN_NOT_PROVEN", "evidence": base_evidence})
            continue
        branch, exit_pc = loop_exit
        add("TEAM_JOIN_COMPLETE", exit_pc, "before_team_join_loop_exit",
            {**base_evidence, "loop_header_pc": _format_pc(branch["target_pc"]),
             "latch_pc": _format_pc(branch["pc"]),
             "latch_assembly": branch["source_line"],
             "qualification": "conditional backward edge encloses a direct join call; team-wide completion still requires dynamic validation"})

    candidates.sort(key=lambda row: (row["pc"], row["type"], row["trigger"]))
    unresolved.sort(key=lambda row: (row["kind"], json.dumps(row["evidence"], sort_keys=True)))
    return {"schema_version": 1, "binary": str(binary),
            "binary_sha256": binary_sha256,
            "status": "CANDIDATES_FOUND" if candidates else "NO_CANDIDATES",
            "candidates": candidates, "unresolved": unresolved,
            "stability": "NOT_CHECKED"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--headers", type=Path,
                        help="optional historical header map for comparison only")
    parser.add_argument("--barriers", type=Path, required=True,
                        help="JSON output from audit_barrier_markers.py")
    parser.add_argument("--disassembly", type=Path,
                        help="objdump -d output; defaults to symbols/disassembly input adjacent to headers")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    header_data = json.loads(args.headers.read_text()) if args.headers else None
    barrier_data = json.loads(args.barriers.read_text())
    if args.disassembly:
        disassembly_path = args.disassembly
    elif args.headers:
        disassembly_path = args.headers.parent / "disassembly.txt"
    else:
        parser.error("--disassembly is required when --headers is omitted")
    result = build_mark_map(binary=str(args.binary.resolve()),
                            binary_sha256=sha256(args.binary),
                            headers=header_data, barriers=barrier_data,
                            disassembly=disassembly_path.read_text())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"status": result["status"],
                      "candidates": len(result["candidates"]),
                      "unresolved": len(result["unresolved"]),
                      "binary_sha256": result["binary_sha256"]}, indent=2))


if __name__ == "__main__":
    main()
