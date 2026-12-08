#!/usr/bin/env python3
"""Deterministic loop-path decisions from SCFG and dynamic publication evidence.

Supported WAIT rules intentionally cover only empty fixed-address integer
polling. Unsupported computation/retry semantics remain UNKNOWN/KEEP; AI input
is neither accepted nor consulted.
"""
import argparse
from collections import defaultdict
import copy
import hashlib
import json
from pathlib import Path
import re
from dcfg_loops import analyze_dcfg
from loop_progress import progress_evidence, retry_evidence, integer_return_contracts


def predicate_kind(candidate):
    if 'compiler_evidence' in candidate:
        return 'COMPILER_PREDICATE' if candidate.get('runtime_predicate') else None
    conditions={x['condition'] for x in candidate.get('source_evidence',[])}
    if len(conditions)!=1:return None
    condition=re.sub(r'\s+','',next(iter(conditions)))
    # Restrict field syntax and boolean grammar. No calls, array index updates,
    # nonzero comparison constants, timeout tests or expression evaluation are guessed.
    field=r'[A-Za-z_]\w*(?:\[[A-Za-z_]\w*\])?(?:(?:->|\.)[A-Za-z_]\w*(?:\[[A-Za-z_]\w*\])?)*'
    if all(re.fullmatch('!'+field,part) for part in condition.split('&&')):
        return 'ANY_NONZERO'
    if re.fullmatch(field,condition):return 'ZERO'
    if re.fullmatch(r'(?:'+field+r'==0|0=='+field+r')',condition):return 'ANY_NONZERO'
    if re.fullmatch(r'(?:'+field+r'!=0|0!='+field+r')',condition):return 'ZERO'
    return None


def validate_poll_episodes(events,loop_id,predicate,load_pcs,*,runtime_predicate=None):
    if predicate=='COMPILER_PREDICATE':
        from compiler_poll_validation import validate_compiler_episodes
        return validate_compiler_episodes(events,loop_id,runtime_predicate)
    groups={};publications={};footer=None;previous_seq=0;invalid=0
    for event in events:
        kind=event.get('event')
        if kind=='COMPLETE':
            if footer is not None:raise ValueError('duplicate dynamic completion')
            footer=event;continue
        seq=event.get('seq')
        if type(seq) is not int or seq<=previous_seq:raise ValueError('poll events sequence invalid')
        previous_seq=seq
        if kind=='POLL_WRITE':publications[seq]=event;continue
        if event.get('loop_id')!=loop_id:continue
        key=(event.get('thread_id'),event.get('episode'))
        if not key[0] or type(key[1]) is not int:raise ValueError('missing poll thread/episode')
        if kind=='POLL_ENTER':
            if key in groups:raise ValueError('duplicate poll entry')
            groups[key]={'entry':seq,'exit':None,'reads':[]}
        elif kind=='POLL_EXIT':
            if key not in groups:invalid+=1;continue
            groups[key]['exit']=seq
        elif kind=='POLL_READ':
            if key not in groups:invalid+=1;continue
            groups[key]['reads'].append(event)
    if not footer or not footer.get('roi_end_seen') or footer.get('missing_registers'):
        raise ValueError('incomplete poll memory evidence')
    proven=[];unproven=[];ready_entries=[]
    for (thread,episode),group in groups.items():
        values={};first_values={};addresses_by_pc=defaultdict(set);proof=None
        for event in group['reads']:
            if event['pc'] not in load_pcs:continue
            addresses_by_pc[event['pc']].add(event['address'])
            value=int(event['value'],16);old=values.get(event['address']);values[event['address']]=value
            first_values.setdefault(event['address'],value)
            publish=publications.get(event.get('writer_seq'))
            if old is None or old==value or not publish:continue
            matched=(publish['thread_id']!=thread and publish['address']==event['address'] and
                publish['value']==event['value'] and publish['size']==event['size'] and
                group['entry']<publish['seq']<event['seq'] and
                event.get('writer_thread_id')==publish['thread_id'] and
                event.get('writer_pc')==publish['pc'])
            exits=(predicate=='ANY_NONZERO' and old==0 and value!=0 or
                   predicate=='ZERO' and old!=0 and value==0)
            if matched and exits:proof={'address':event['address'],'read_pc':event['pc'],
                'writer_thread_id':publish['thread_id'],'writer_pc':publish['pc'],
                'writer_seq':publish['seq'],'observed_change_seq':event['seq']}
        invariant=all(len(v)==1 for v in addresses_by_pc.values())
        closed=group['exit'] is not None
        if proof and invariant and closed and proof['observed_change_seq']<group['exit']:
            proven.append({'thread_id':thread,'episode':episode,'exit_seq':group['exit'],**proof})
        elif closed and invariant and first_values and (
                predicate=='ZERO' and all(v==0 for v in first_values.values()) or
                predicate=='ANY_NONZERO' and any(v!=0 for v in first_values.values())):
            ready_entries.append({'thread_id':thread,'episode':episode,'reason':'ready predicate observed on first check; not a peer-publication proof'})
        else:unproven.append({'thread_id':thread,'episode':episode,'closed':closed,
                             'address_invariant':invariant,'reason':'no complete peer-publication -> predicate-change -> exit chain'})
    return {'loop_id':loop_id,'observed_episodes':len(groups),'proven_episodes':len(proven),
        'unproven_episodes':len(unproven),'ready_on_entry_episodes':len(ready_entries),'malformed_events':invalid,
        'proofs':proven,'ready_on_entry':ready_entries,'unproven':unproven,
        'scope':'observed executions only; no universal memory-ordering proof'}


def classify_paths(graph,scfg,candidates,runs,progress_by_header=None):
    if graph['binary_sha256']!=scfg['binary_sha256']:raise ValueError('loop/SCFG hash mismatch')
    result=copy.deepcopy(graph);nodes={n['id']:n for n in scfg['nodes']}
    loop_by_head={x['header']:x for x in result['loops']};filtered=set();summaries=[]
    for loop in result['loops']:
        loop.update(type='UNKNOWN',decision='KEEP',compute_mark_eligible=True,
            mark_status='UNKNOWN',classification_rule='unclassified_keep_v1')
    for loop in result['loops']:
        progress=(progress_by_header or {}).get(loop['header'])
        if progress and progress['type'] in {'COMPUTE','RETRY'}:
            loop.update(type=progress['type'],decision='KEEP',classification_rule=progress['rule'],
                        progress_evidence=progress)
    for candidate in candidates:
        loop=loop_by_head.get(candidate['header_pc']);pred=predicate_kind(candidate)
        pcs=set(candidate['instruction_pcs']);load_pcs={x['pc'] for x in candidate.get('loads',[])}
        reports=[validate_poll_episodes(events,candidate['runtime_loop_id'],pred,load_pcs,runtime_predicate=candidate.get('runtime_predicate')) for events in runs] if pred else []
        body_pcs={pc for block in loop['body'] for pc in nodes[block]['instruction_pcs']} if loop else set()
        supported=loop is not None and body_pcs==pcs and bool(load_pcs) and pred is not None and loop.get('structure_status','DIRECT_SCFG')=='DIRECT_SCFG'
        # Require all observed entries to be paired and proven, rather than
        # using one successful episode to label every occurrence unconditionally.
        validated=(supported and len(reports)>=2 and all(
            r['proven_episodes']>0 and r['proven_episodes']+r['ready_on_entry_episodes']==r['observed_episodes']
            and r['malformed_events']==0 for r in reports))
        summaries.append({'header_pc':candidate['header_pc'],'runtime_loop_id':candidate['runtime_loop_id'],
            'supported_predicate':pred,'exact_machine_body_match':body_pcs==pcs,
            'decision':'FILTER' if validated else 'KEEP','run_evidence':reports})
        if validated:
            filtered.update(pcs)
            loop.update(type='WAIT',decision='FILTER',compute_mark_eligible=False,
                classification_rule='empty_invariant_poll_peer_publication_exit_v1',
                classification_reason='Exact pure machine loop plus independent publication/predicate/exit proofs',
                instruction_pcs=sorted(pcs,key=lambda x:int(x,16)),runtime_evidence=summaries[-1])
    # Parent cycles include both a proven wait subset and retained paths. Do
    # not claim the retained paths are all confirmed computation.
    byid={x['loop_id']:x for x in result['loops']}
    for loop in sorted(result['loops'],key=lambda x:len(x['body'])):
        if loop['type']!='WAIT':continue
        parent=loop.get('parent')
        while parent:
            p=byid[parent]
            if p['type']!='WAIT':
                p.update(type='MIXED',decision='KEEP',classification_rule='contains_confirmed_wait_and_retained_paths_v1',
                         retained_paths_semantics='NOT_ALL_CONFIRMED_COMPUTE')
            parent=p.get('parent')
    result.update(filter_instruction_pcs=sorted(filtered,key=lambda x:int(x,16)),
        candidate_validation=summaries,classification_mode='deterministic_rules_no_AI_input',
        completeness='supported compiler or explicitly legacy polling rules only; other loops UNKNOWN/KEEP')
    return result


def classify_inventory(inventory, candidates, runs):
    """Classify a canonical inventory, independently of its discovery backend."""
    if inventory.get('binary_sha256')!=candidates.get('binary_sha256'):
        raise ValueError('inventory/candidate binary mismatch')
    if candidates.get('candidate_backend')!='machine_loop_inventory':
        raise ValueError('unsupported machine candidate producer')
    from compiler_poll_validation import validate_compiler_episodes
    result=copy.deepcopy(inventory);selected=set();summaries=[]
    byid={r['loop_id']:r for r in result['loops']}
    for loop in result['loops']:
        loop.update(header=loop['header_pc'],type='UNKNOWN',decision='KEEP',
                    classification_reason='no complete supported waiting proof')
    seen=set()
    for candidate in candidates['candidates']:
        loop=byid.get(candidate['loop_id']);pcs=set(candidate['instruction_pcs'])
        if loop is None or set(loop['body_instruction_pcs'])!=pcs or candidate['loop_id'] in seen:
            raise ValueError('candidate does not match exact loop body')
        seen.add(candidate['loop_id'])
        reports=[validate_compiler_episodes(events,candidate['runtime_loop_id'],candidate['runtime_predicate']) for events in runs]
        proven=len(reports)>=2 and all(r['proven_episodes']>0 and not r['malformed_events']
            and r['proven_episodes']+r['ready_on_entry_episodes']==r['observed_episodes'] for r in reports)
        summary={'loop_id':loop['loop_id'],'runtime_loop_id':candidate['runtime_loop_id'],
                 'decision':'FILTER' if proven else 'KEEP','run_evidence':reports}
        summaries.append(summary)
        if proven:
            selected.update(pcs)
            loop.update(type='WAIT',decision='FILTER',instruction_pcs=candidate['instruction_pcs'],
                runtime_evidence=summary,classification_reason='machine pure poll with independent peer publication and exit proofs')
    for loop in result['loops']:
        if loop['type']!='WAIT':continue
        parent=loop.get('parent_loop_id');visited=set()
        while parent:
            if parent in visited or parent not in byid:raise ValueError('invalid loop parent chain')
            visited.add(parent);p=byid[parent]
            if p['type']!='WAIT':p.update(type='MIXED',decision='KEEP')
            parent=p.get('parent_loop_id')
    result.update(filter_instruction_pcs=sorted(selected,key=lambda p:int(p,16)),
        candidate_validation=summaries,classification_mode='deterministic_rules_no_AI_input',
        completeness='supported machine polling subset; unproven and unsupported loops KEEP')
    return result


def main():
    p=argparse.ArgumentParser();p.add_argument('--scfg',type=Path,required=True);p.add_argument('--dcfg',type=Path,nargs='+',required=True);p.add_argument('--candidates',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--build-evidence',type=Path);p.add_argument('--disassembly',type=Path);a=p.parse_args()
    scfg=json.loads(a.scfg.read_text());candidate_doc=json.loads(a.candidates.read_text())
    if candidate_doc['binary_sha256']!=scfg['binary_sha256']:raise ValueError('candidate/SCFG hash mismatch')
    if candidate_doc.get('candidate_backend')=='gcc_gimple_api':
        if not a.disassembly:raise ValueError('compiler candidate admission requires final ELF disassembly')
        from compiler_poll_candidates import discover_compiler
        regenerated=discover_compiler(candidate_doc['compiler_ir_manifest'],a.scfg,a.disassembly)
        if hashlib.sha256(Path(candidate_doc['compiler_ir_manifest']).read_bytes()).hexdigest()!=candidate_doc['compiler_ir_manifest_sha256']:
            raise ValueError('compiler IR manifest changed')
        stripped=[{k:v for k,v in row.items() if k!='runtime_loop_id'} for row in candidate_doc['candidates']]
        if regenerated['candidates']!=stripped:raise ValueError('compiler candidates differ from deterministic compiler/ELF derivation')
    graphs=[];runs=[]
    for path in a.dcfg:
        graphs.append(analyze_dcfg(scfg,json.loads(path.read_text())))
        with (path.parent/'poll-events.jsonl').open() as stream:runs.append([json.loads(l) for l in stream])
    # The final body uses the union of all observed edges, preserving SCFG paths.
    all_edges=[]
    for path in a.dcfg:all_edges.extend(json.loads(path.read_text())['edges'])
    combined={'binary_sha256':scfg['binary_sha256'],'complete':True,'edge_coverage':'all_control_flow','edges':all_edges}
    graph=analyze_dcfg(scfg,combined)
    progress={}
    if a.build_evidence and a.disassembly:
        build=json.loads(a.build_evidence.read_text())
        if build['binary_sha256']!=scfg['binary_sha256']:raise ValueError('compiler/SCFG hash mismatch')
        integer_functions=set()
        for artifact in build['compiler_artifacts']:
            path=Path(artifact['path'])
            if path.suffix=='.optimized':
                if hashlib.sha256(path.read_bytes()).hexdigest()!=artifact['sha256']:raise ValueError('compiler artifact changed')
                integer_functions.update(integer_return_contracts(path.read_text()))
        disassembly=a.disassembly.read_text()
        if hashlib.sha256(disassembly.encode()).hexdigest()!=scfg.get('disassembly_sha256'):
            raise ValueError('SCFG/disassembly hash mismatch')
        nodes={n['id']:n for n in scfg['nodes']}
        from static_mark_map import _parse_disassembly
        by_function=defaultdict(list)
        for ins in _parse_disassembly(disassembly):by_function[ins['function']].append(ins)
        for loop in graph['loops']:
            pcs=[pc for node in loop['body'] for pc in nodes[node]['instruction_pcs']]
            function_rows=by_function[nodes[loop['header']]['function_name']]
            proof=retry_evidence(function_rows,pcs)
            if proof['type']=='UNKNOWN':
                proof=progress_evidence(function_rows,pcs,integer_return=nodes[loop['header']]['function_name'] in integer_functions)
            progress[loop['header']]=proof
    result=classify_paths(graph,scfg,candidate_doc['candidates'],runs,progress)
    result['inputs']={'scfg_sha256':hashlib.sha256(a.scfg.read_bytes()).hexdigest(),
                     'dcfg_sha256':[hashlib.sha256(x.read_bytes()).hexdigest() for x in a.dcfg],
                     'candidate_sha256':hashlib.sha256(a.candidates.read_bytes()).hexdigest()}
    result['algorithm_sha256']={name:hashlib.sha256((Path(__file__).parent/name).read_bytes()).hexdigest() for name in ['classify_loop_paths.py','compiler_poll_validation.py','compiler_poll_candidates.py','dcfg_loops.py']}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({'loop_types':{t:sum(x['type']==t for x in result['loops']) for t in ['COMPUTE','WAIT','MIXED','RETRY','UNKNOWN']},'filtered_pcs':result['filter_instruction_pcs'],
          'candidate_runs':[{'header':x['header_pc'],'decision':x['decision'],'proven':[r['proven_episodes'] for r in x['run_evidence']],'total':[r['observed_episodes'] for r in x['run_evidence']]} for x in result['candidate_validation']]}))
if __name__=='__main__':main()
