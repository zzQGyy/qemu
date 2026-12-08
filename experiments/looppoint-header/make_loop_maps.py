#!/usr/bin/env python3
"""Compose loop-classified U-mode filters and mark candidates by script only."""
import argparse
import copy
import hashlib
import json
from pathlib import Path


def generate_loop_maps(scfg,classified,marks,base_filter_text):
    if len({scfg.get('binary_sha256'),classified.get('binary_sha256'),marks.get('binary_sha256')})!=1:
        raise ValueError('SCFG/classification/mark hash mismatch')
    if classified.get('classification_mode')!='deterministic_rules_no_AI_input':
        raise ValueError('unsupported classification producer')
    bounds={}
    for node in scfg['nodes']:
        pcs=[int(pc,16) for pc in node['instruction_pcs']];end=int(node['end'],16)
        for i,pc in enumerate(pcs):bounds[pc]=pcs[i+1] if i+1<len(pcs) else end
    ranges=[]
    for line in base_filter_text.splitlines():
        fields=line.split()
        if not fields or fields[0].startswith('#'):continue
        a,b=(int(x,16) for x in fields)
        if b<=a:raise ValueError('invalid base filter range')
        ranges.append((a,b))
    selected={int(pc,16) for pc in classified['filter_instruction_pcs']}
    for pc in selected:
        if pc not in bounds:raise ValueError('filter PC is not an instruction start')
        ranges.append((pc,bounds[pc]))
    wait_proven=set()
    for loop in classified['loops']:
        if loop.get('type')!='WAIT' or loop.get('decision')!='FILTER':continue
        evidence=loop.get('runtime_evidence',{}).get('run_evidence',[])
        if len(evidence)<2 or any(r.get('proven_episodes',0)<1 or
                r.get('proven_episodes',0)+r.get('ready_on_entry_episodes',0)!=r.get('observed_episodes')
                or r.get('malformed_events',0) for r in evidence):
            continue
        wait_proven.update(int(pc,16) for pc in loop.get('instruction_pcs',[]))
    if selected!=wait_proven:raise ValueError('new filter PCs lack matching two-run WAIT evidence')
    merged=[]
    for a,b in sorted(set(ranges)):
        if merged and a<=merged[-1][1]:merged[-1]=(merged[-1][0],max(b,merged[-1][1]))
        else:merged.append((a,b))
    out=copy.deepcopy(marks);out['candidates']=[];rejected=[]
    types={loop['header']:loop['type'] for loop in classified['loops']}
    for row in marks.get('candidates',[]):
        pc=int(row['pc'],16)
        if row['type']=='LOOP_HEAD' and any(a<=pc<b for a,b in merged):
            rejected.append({**row,'reason':'confirmed WAIT or filtered synchronization header'});continue
        record=copy.deepcopy(row)
        if row['type']=='LOOP_HEAD':record['loop_type']=types.get(row['pc'],'UNKNOWN')
        out['candidates'].append(record)
    out['stability']='REQUIRES_REPROFILE_WITH_NEW_FILTER';out['rejected_compute_loop_marks']=rejected
    return {'binary_sha256':scfg['binary_sha256'],'filter_ranges':[[hex(a),hex(b)] for a,b in merged],
            'filter_map_text':''.join(f'{a:#x}\t{b:#x}\n' for a,b in merged),'mark_map':out,
            'new_filter_instruction_pcs':classified['filter_instruction_pcs'],
            'M_S_policy':'FILTER by runtime privilege, not PC ranges',
            'U_policy':'FILTER admitted ranges and existing context rules; all unsupported paths KEEP',
            'ai_review_consumed':False}


def main():
    p=argparse.ArgumentParser();p.add_argument('--scfg',type=Path,required=True);p.add_argument('--classification',type=Path,required=True);p.add_argument('--base-marks',type=Path,required=True);p.add_argument('--base-filter',type=Path,required=True);p.add_argument('--base-operations',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    result=generate_loop_maps(json.loads(a.scfg.read_text()),json.loads(a.classification.read_text()),json.loads(a.base_marks.read_text()),a.base_filter.read_text())
    a.output.mkdir(parents=True,exist_ok=False)
    (a.output/'filter-ranges.tsv').write_text(result['filter_map_text'])
    (a.output/'mark-map.json').write_text(json.dumps(result['mark_map'],indent=2)+'\n')
    (a.output/'sync-operations.tsv').write_bytes(a.base_operations.read_bytes())
    manifest={k:v for k,v in result.items() if k not in ['mark_map','filter_map_text']}
    manifest.update(status='GENERATED_REQUIRES_APPLY_AND_MARK_REVALIDATION',
        filter_map_sha256=hashlib.sha256(result['filter_map_text'].encode()).hexdigest(),
        context_operations_sha256=hashlib.sha256(a.base_operations.read_bytes()).hexdigest(),
        inputs={name:{'path':str(path),'sha256':hashlib.sha256(path.read_bytes()).hexdigest()} for name,path in [('scfg',a.scfg),('classification',a.classification),('base_marks',a.base_marks),('base_filter',a.base_filter)]})
    (a.output/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print(json.dumps({'new_filtered_pcs':result['new_filter_instruction_pcs'],'rejected_wait_marks':len(result['mark_map']['rejected_compute_loop_marks'])}))
if __name__=='__main__':main()
