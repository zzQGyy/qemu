#!/usr/bin/env python3
"""Discover polling candidates from compiler IR and final ELF by default.

This emits evidence and KEEP decisions. Cross-thread memory publication and
per-wait exit correlation are still required for final semantic validation.
No map addresses are supplied by AI or historical maps.
"""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import subprocess
from elf_decode import parse_disassembly as _parse_disassembly, CONDITIONAL_BRANCHES
from four_layer_maps import compiler_loop_records

LOADS={'ld','lw','lwu','lh','lhu','lb','lbu','c.ld','c.lw','c.ldsp','c.lwsp'}
JUMPS={'j','c.j'}


def empty_wait_conditions(text):
    # Preserve original physical line numbers while discarding comments and
    # m4 directives. Function calls and side effects in predicates are rejected.
    clean=re.sub(r'/\*.*?\*/|//[^\n]*',lambda m:'\n'*m.group(0).count('\n'),text,flags=re.S)
    clean=re.sub(r'(?m)^[ \t]*#(?:line\s+)?\s*\d+[^\n]*$','',clean)
    rows=[]
    for match in re.finditer(r'\bwhile\s*\(',clean):
        start=match.end();depth=1;i=start
        while i<len(clean) and depth:
            if clean[i]=='(':depth+=1
            if clean[i]==')':depth-=1
            i+=1
        if depth:continue
        condition=clean[start:i-1].strip();tail=clean[i:]
        body=re.match(r'\s*(;|\{[\s;]*\})',tail)
        if not body:continue
        if re.search(r'\+\+|--|(?<![=!<>])=(?!=)',condition):continue
        if re.search(r'\b[A-Za-z_]\w*\s*\(',condition):continue
        if not re.search(r'\b[A-Za-z_]\w*',condition):continue
        rows.append({'condition':condition,'line_begin':clean.count('\n',0,match.start())+1,
                     'line_end':clean.count('\n',0,i+body.end())+1,
                     'body':'EMPTY','predicate_side_effects':'NONE_IN_SUPPORTED_SYNTAX'})
    return rows


def pure_poll_bodies(disassembly, headers, *, parsed_functions=None):
    functions=parsed_functions
    if functions is None:
        functions=defaultdict(list)
        for ins in _parse_disassembly(disassembly):functions[ins['function']].append(ins)
    results=[]
    for header in headers:
        evidence=header.get('evidence',{})
        if not evidence.get('dominates_latch'):continue
        fn=evidence.get('function');rows=functions.get(fn,[]);by_pc={x['pc']:x for x in rows};pred=defaultdict(set)
        head=int(header['pc'],16);latches=[int(x,16) for x in evidence.get('backedge_sources',[])]
        if head not in by_pc or not latches:continue
        explicit=header.get('body_instruction_pcs')
        if explicit is not None:
            nodes={int(pc,16) for pc in explicit}
            if not nodes<=set(by_pc):continue
        else:
            for ins in rows:
                pc=ins['pc'];op=ins['mnemonic'];next_pc=pc+ins['size'];target=ins['target_pc']
                if op in CONDITIONAL_BRANCHES:succ={next_pc,target}
                elif op in JUMPS:succ={target}
                elif op in {'ret','jr','c.jr'}:succ=set()
                else:succ={next_pc}
                for child in succ:
                    if child in by_pc:pred[child].add(pc)
            nodes={head};stack=list(latches)
            while stack:
                pc=stack.pop()
                if pc in nodes:continue
                nodes.add(pc);stack.extend(pred[pc]-nodes)
        body=[by_pc[x] for x in sorted(nodes)]
        if len(body)>32 or not any(x['mnemonic'] in LOADS for x in body):continue
        # First implementation intentionally supports only loads and control:
        # address arithmetic, atomics, calls, stores and computation stay KEEP.
        if any(x['mnemonic'] not in LOADS|CONDITIONAL_BRANCHES|JUMPS|{'nop','c.nop'} for x in body):continue
        loads=[];written=set();valid=True
        for ins in body:
            if ins['mnemonic'] not in LOADS:continue
            operands=ins['operands'].split('#',1)[0]
            match=re.match(r'\s*(\w+)\s*,\s*(-?(?:0x)?[0-9a-fA-F]+)?\((\w+)\)',operands)
            if not match:valid=False;break
            destination,offset,base=match.groups();written.add(destination)
            loads.append({'pc':hex(ins['pc']),'destination':destination,'base_register':base,'offset':offset or '0'})
        if not valid or any(x['base_register'] in written for x in loads):continue
        # Each predicate must test a repeated load. Other operands are loop-
        # invariant because this body contains no non-load register writes.
        # This only admits a candidate; its exit value needs dynamic proof.
        invariant_predicates=set()
        for ins in body:
            if ins['mnemonic'] not in CONDITIONAL_BRANCHES:continue
            registers=ins['operands'].split('#',1)[0].split(',')[:-1]
            registers={x.strip() for x in registers}
            if not registers or not registers.intersection(written):valid=False
            invariant_predicates.update(registers-written-{'zero','x0'})
        if not valid:continue
        results.append({'header_pc':hex(head),'function':fn,'latches':[hex(x) for x in latches],
            'instruction_pcs':[hex(x['pc']) for x in body],'loads':loads,
            'invariant_predicate_registers':sorted(invariant_predicates),
            'assembly':[x['source_line'] for x in body],
            'machine_evidence':'natural loop; only invariant-address loads and predicate branches; no stores/calls/progress operations'})
    return results


def discover_machine(inventory, disassembly):
    """Use canonical machine loops; no source syntax or IR admission gate."""
    from cfg_graph import adjacency, dominators
    from elf_decode import control
    from compiler_poll_validation import register, ABI
    instructions={hex(i['pc']):i for i in _parse_disassembly(disassembly)}
    functions=defaultdict(list)
    for ins in instructions.values():functions[ins['function']].append(ins)
    candidates=[];rejected=[]
    for loop in inventory['loops']:
        reason=None;candidate=None
        if loop['structure']!='NATURAL_LOOP' or loop['coverage']['unresolved']:
            reason='unsupported_or_unresolved_structure'
        pcs=set(loop['body_instruction_pcs'])
        if not reason and len(pcs)>32:reason='body_exceeds_supported_pure_poll_limit'
        if not reason and (not pcs or not pcs<=set(instructions)):
            reason='machine_body_missing_from_ELF'
        if not reason:
            fn=instructions[loop['header_pc']]['function']
            header={'pc':loop['header_pc'],'body_instruction_pcs':loop['body_instruction_pcs'],
                    'evidence':{'function':fn,'dominates_latch':True,'backedge_sources':loop['latch_pcs']}}
            bodies=pure_poll_bodies(disassembly,[header],parsed_functions=functions)
            if not bodies:reason='unsupported_body_or_side_effects'
            else:candidate=bodies[0]
        tests=[]
        if not reason:
            branches=sorted([instructions[p] for p in pcs if instructions[p]['mnemonic'] in CONDITIONAL_BRANCHES],key=lambda i:i['pc'])
            loads=candidate['loads']
            if len(branches)!=len(loads) or not branches:
                reason='predicate_load_count_mismatch'
        if not reason:
            edges=[]
            for pc in pcs:
                ins=instructions[pc];kind,dst=control(ins)
                next_pc=ins['pc']+ins['size']
                targets=([dst,next_pc] if kind=='branch' else [dst] if kind=='jump' else [next_pc])
                edges.extend((pc,hex(t)) for t in targets if t is not None and hex(t) in pcs)
            succ,pred=adjacency(pcs,edges);_,dominates=dominators(loop['header_pc'],pcs,succ,pred)
            destinations=[register(l['destination']) for l in loads]
            if len(set(destinations))!=len(destinations) or any(register(l['base_register']) in destinations for l in loads):
                reason='overwritten_load_or_address_register'
        if not reason:
            for branch in branches:
                args=[a.strip() for a in branch['operands'].split('#')[0].split(',')]
                op=branch['mnemonic']
                if op in {'beqz','bnez','c.beqz','c.bnez'}:
                    left,right=args[0],'zero';equal=op in {'beqz','c.beqz'}
                elif op in {'beq','bne'}:
                    left,right=args[:2];equal=op=='beq'
                else:reason='unsupported_predicate_relation';break
                lr,rr=register(left),register(right)
                matching=[l for l in loads if register(l['destination']) in {lr,rr}]
                if len(matching)!=1 or lr==rr:reason='predicate_not_dependent_on_unique_load';break
                load=matching[0];dest=register(load['destination']);target=rr if lr==dest else lr
                if not dominates(load['pc'],hex(branch['pc'])):
                    reason='load_does_not_dominate_predicate';break
                taken_inside=hex(branch['target_pc']) in pcs
                fall_inside=hex(branch['pc']+branch['size']) in pcs
                if taken_inside==fall_inside:reason='predicate_must_have_one_loop_exit';break
                predicate={'branch_pc':hex(branch['pc']),'load_pc':load['pc'],'load_register':ABI[dest],
                    'target_register':ABI[target],'continue_comparison':'eq_expr' if equal==taken_inside else 'ne_expr',
                    'target_kind':'constant' if target==0 else 'loop_invariant',
                    'exit_pc':hex(branch['pc']+branch['size']) if taken_inside else hex(branch['target_pc'])}
                if target==0:predicate['target_value']=0
                tests.append(predicate)
            if not reason and len({t['load_pc'] for t in tests})!=len(loads):reason='load_has_no_unique_predicate'
            if not reason and len(tests)>1 and not all(t['target_kind']=='constant' and t['target_value']==0
                    and t['continue_comparison']=='eq_expr' for t in tests):
                reason='unsupported_multiple_predicate_combination'
        if reason:
            rejected.append({'loop_id':loop['loop_id'],'header_pc':loop['header_pc'],'decision':'KEEP','reason':reason})
            continue
        predicate=tests[0] if len(tests)==1 else {'combine':'all','tests':tests}
        candidates.append({**candidate,'loop_id':loop['loop_id'],'runtime_loop_id':len(candidates)+1,
            'runtime_predicate':predicate,'machine_evidence_version':1,'decision':'KEEP',
            'status':'MACHINE_POLL_CANDIDATE','source_evidence':[]})
    return {'schema_version':2,'binary_sha256':inventory['binary_sha256'],
        'candidate_backend':'machine_loop_inventory','candidates':candidates,'rejected':rejected,
        'AI_input_used':False,'automatic_filter_map_changed':False,
        'limitation':'equality polling or independent zero conjunction; all unsupported loops remain KEEP'}


def source_wait_records(directory):
    # m4-generated .c files can retain DWARF references to original .C files.
    # Join source locations by their exact resolved path, never by basename.
    return {str(p.resolve()):empty_wait_conditions(p.read_text())
            for p in sorted(Path(directory).iterdir())
            if p.is_file() and p.suffix in {'.c','.C'}}


def discover_legacy(root,workload):
    static=root/'static-v3'/workload;marks=json.loads((static/'static-mark-map.json').read_text())
    compiler=json.loads((root/'build-evidence'/workload/'compiler-loops.json').read_text())
    if compiler['binary_sha256']!=marks['binary_sha256']:raise ValueError('compiler/ELF identity mismatch')
    loops=pure_poll_bodies((static/'static-inputs/disassembly.txt').read_text(),[x for x in marks['candidates'] if x['type']=='LOOP_HEAD'])
    build=json.loads((root/'build-evidence'/workload/'manifest.json').read_text());binary=build['binary']
    counts={}
    sources=source_wait_records(root/'source'/workload/'build/rv64/profiling/obj')
    dynamic=root/'apply'/workload/'rep-000/profile/instruction-pcs.jsonl'
    if dynamic.exists():
        with dynamic.open() as stream:
            for l in stream:
                d=json.loads(l)
                if d.get('type')=='pc':counts[d['pc']]=d
    found=[]
    for loop in loops:
        text=subprocess.check_output(['riscv64-linux-gnu-addr2line','-e',binary,*loop['instruction_pcs']],text=True)
        matches=[]
        for location in text.splitlines():
            loc=re.match(r'(.+):(\d+)',location)
            if not loc:continue
            src=str(Path(loc.group(1)).resolve());line=int(loc.group(2))
            for condition in sources.get(src,[]):
                if condition['line_begin']<=line<=condition['line_end']:
                    record={'source':src,**condition}
                    if record not in matches:matches.append(record)
        if not matches:continue
        compiler_rows=[x for x in compiler['loops'] if x['function']==loop['function']]
        if not compiler_rows:continue
        observed=[counts.get(pc,{}) for pc in loop['instruction_pcs']]
        found.append({**loop,'source_evidence':matches,'compiler_function_loop_evidence':compiler_rows,
            'compiler_to_machine_exact_loop_identity':'NOT_PROVEN_BY_FUNCTION_JOIN',
            'dynamic_user_dispatches':sum(x.get('roi_privilege',{}).get('U',0) for x in observed),
            'currently_kept_dispatches':sum(x.get('roi_pc_kept',0) for x in observed),
            'status':'CUSTOM_POLL_WAIT_CANDIDATE','decision':'KEEP',
            'next_required_evidence':['runtime polling addresses','publication by another logical thread to matching address','predicate change and wait exit correlation']})
    return {'schema_version':1,'workload':workload,'binary_sha256':marks['binary_sha256'],
        'status':'CANDIDATES_FOUND' if found else 'NO_SUPPORTED_CANDIDATE',
        'candidates':found,'automatic_filter_map_changed':False,
        'limitation':'Conservative fixed-address empty polling subset; no arbitrary custom-spin completeness claim.'}


def discover(root,workload,*,compiler_ir_manifest=None,scfg_path=None,legacy_source_parser=False):
    if legacy_source_parser:
        return discover_legacy(root,workload)
    manifest=Path(compiler_ir_manifest) if compiler_ir_manifest else root/'compiler-ir'/workload/'manifest.json'
    scfg=Path(scfg_path) if scfg_path else root/'scfg'/workload/'scfg.json'
    if not manifest.is_file():
        raise FileNotFoundError('compiler IR evidence required; run compiler_ir.py and pass --compiler-ir-manifest (legacy syntax parser is explicit opt-in only)')
    from compiler_poll_candidates import discover_compiler
    result=discover_compiler(manifest,scfg,root/'static-v3'/workload/'static-inputs/disassembly.txt')
    result['workload']=workload
    return result


def main():
    p=argparse.ArgumentParser();p.add_argument('--root',type=Path,required=True);p.add_argument('--workload',required=True);p.add_argument('--compiler-ir-manifest',type=Path);p.add_argument('--scfg',type=Path);p.add_argument('--legacy-source-parser',action='store_true');a=p.parse_args()
    result=discover(a.root,a.workload,compiler_ir_manifest=a.compiler_ir_manifest,scfg_path=a.scfg,legacy_source_parser=a.legacy_source_parser);out=a.root/'custom-poll-candidates';out.mkdir(exist_ok=True)
    (out/f'{a.workload}.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result,indent=2))
if __name__=='__main__':main()
