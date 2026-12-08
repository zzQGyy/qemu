"""Classify canonical machine loops from independent raw runtime evidence."""
import copy

def classify_inventory(inventory, candidates, runs):
    """Classify a canonical inventory, independently of its discovery backend."""
    if inventory.get('binary_sha256')!=candidates.get('binary_sha256'):
        raise ValueError('inventory/candidate binary mismatch')
    if candidates.get('candidate_backend')!='machine_loop_inventory':
        raise ValueError('unsupported machine candidate producer')
    from lp_pipeline.validation.predicates import validate_compiler_episodes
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
