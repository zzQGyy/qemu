#!/usr/bin/env python3
"""SCFG/DCFG graph analysis with conservative loop structure, not AI labels.

This is an independent architecture-neutral graph backend. It does not claim
binary or algorithmic equivalence with Intel's DCFG Kit implementation.
"""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re

FLOW_KINDS={'flow','branch','fallthrough','indirect_flow','call_return'}
SPECIAL_KINDS={'call','return','tail_call','resume','discontinuity'}


def _postorder(nodes,succ,roots):
    seen=set();order=[]
    for root in roots:
        if root not in nodes or root in seen:continue
        seen.add(root);stack=[(root,iter(sorted(succ[root]&nodes)))]
        while stack:
            node,children=stack[-1]
            child=next(children,None)
            if child is None:order.append(node);stack.pop()
            elif child not in seen:
                seen.add(child);stack.append((child,iter(sorted(succ[child]&nodes))))
    return order


def _components(nodes,succ,pred):
    order=_postorder(nodes,succ,sorted(nodes));seen=set();result=[]
    for root in reversed(order):
        if root in seen:continue
        component=set();stack=[root];seen.add(root)
        while stack:
            node=stack.pop();component.add(node)
            for parent in pred[node]&nodes:
                if parent not in seen:seen.add(parent);stack.append(parent)
        result.append(component)
    return result


def _idom(entry,nodes,succ,pred):
    rpo=list(reversed(_postorder(nodes,succ,[entry])));rank={n:i for i,n in enumerate(rpo)}
    idom={entry:entry}
    def intersect(a,b):
        while a!=b:
            while rank[a]>rank[b]:a=idom[a]
            while rank[b]>rank[a]:b=idom[b]
        return a
    changed=True
    while changed:
        changed=False
        for n in rpo[1:]:
            parents=sorted(p for p in pred[n] if p in idom)
            if not parents:continue
            value=parents[0]
            for parent in parents[1:]:value=intersect(value,parent)
            if idom.get(n)!=value:idom[n]=value;changed=True
    tree=defaultdict(set)
    for child,parent in idom.items():
        if child!=parent:tree[parent].add(child)
    clock=0;start={};end={};stack=[(entry,False)]
    while stack:
        n,closing=stack.pop()
        if closing:end[n]=clock;clock+=1
        else:
            start[n]=clock;clock+=1;stack.append((n,True))
            stack.extend((child,False) for child in sorted(tree[n],reverse=True))
    def dominates(a,b):return a in start and b in start and start[a]<=start[b] and end[b]<=end[a]
    return idom,dominates


def analyze_dcfg(scfg,dcfg):
    binary=scfg.get('binary_sha256')
    if not re.fullmatch('[0-9a-f]{64}',str(binary)) or dcfg.get('binary_sha256')!=binary:
        raise ValueError('SCFG/DCFG ELF hash mismatch')
    if dcfg.get('missing_registers',0) or dcfg.get('call_stack_diagnostics',0) or dcfg.get('unknown_blocks',0):
        raise ValueError('DCFG capture diagnostics prevent complete graph admission')
    if dcfg.get('complete') is not True or dcfg.get('edge_coverage')!='all_control_flow':
        raise ValueError('DCFG coverage must be complete all_control_flow, not backedges only')
    nodes={}
    for row in scfg.get('nodes',[]):
        if row['id'] in nodes:raise ValueError('duplicate SCFG node')
        if not row.get('function'):raise ValueError('SCFG node missing function')
        nodes[row['id']]=row
    entries=scfg.get('entries',{})
    byfn=defaultdict(set);succ={n:set() for n in nodes};pred={n:set() for n in nodes}
    for n,row in nodes.items():byfn[row['function']].add(n)
    def add(a,b):
        if a not in nodes or b not in nodes:raise ValueError('edge references unknown block; normalize block splits first')
        if nodes[a]['function']!=nodes[b]['function']:raise ValueError('cross-function flow edge')
        succ[a].add(b);pred[b].add(a)
    for edge in scfg.get('edges',[]):add(edge['src'],edge['dst'])
    counts=defaultdict(Counter);context_counts=defaultdict(Counter);special=[]
    for edge in dcfg.get('edges',[]):
        a,b=edge['src'],edge['dst'];kind=edge.get('kind')
        if not edge.get('thread_id') or not edge.get('context'):raise ValueError('dynamic edge missing thread/context')
        count=edge.get('count')
        if type(count) is not int or count<=0:raise ValueError('invalid dynamic edge count')
        if a not in nodes or b not in nodes:raise ValueError('dynamic edge references unknown block')
        if kind in SPECIAL_KINDS:special.append(edge);continue
        if kind not in FLOW_KINDS:raise ValueError('unknown dynamic edge kind')
        add(a,b);counts[a,b][str(edge['thread_id'])]+=count
        context_counts[a,b][str(edge['thread_id'])+'|'+str(edge['context'])]+=count
    loops=[];irreducible=[];unreachable=[]
    for fn,fnodes in sorted(byfn.items()):
        entry=entries.get(fn)
        if entry not in fnodes:raise ValueError('function missing valid SCFG entry')
        idom,dominates=_idom(entry,fnodes,succ,pred);reachable=set(idom)
        unreachable.extend(sorted(fnodes-reachable));headers=defaultdict(list)
        for source in sorted(reachable):
            for target in sorted(succ[source]&reachable):
                if dominates(target,source):headers[target].append(source)
        fnloops=[]
        for head,latches in sorted(headers.items()):
            body={head};stack=list(latches)
            while stack:
                n=stack.pop()
                if n in body:continue
                if not dominates(head,n):raise ValueError('invalid natural loop predecessor')
                body.add(n);stack.extend((pred[n]&reachable)-body)
            perthread=Counter();percontext=Counter()
            for latch in latches:perthread.update(counts[latch,head]);percontext.update(context_counts[latch,head])
            uid='loop-'+hashlib.sha256((binary+'|'+fn+'|'+head).encode()).hexdigest()[:20]
            structure_status='UNRESOLVED_TRANSFERS_IN_FUNCTION' if any(x.get('function')==fn for x in scfg.get('unresolved',[])) else 'DIRECT_SCFG'
            loop={'structure_status':structure_status,'loop_id':uid,'function':fn,'header':head,'body':sorted(body),'latches':sorted(latches),
                  'entry_edges':[{'src':a,'dst':b} for b in sorted(body) for a in sorted(pred[b]-body)],
                  'exit_edges':[{'src':a,'dst':b} for a in sorted(body) for b in sorted(succ[a]-body)],
                  'backedge_count_by_thread':dict(sorted(perthread.items())),
                  'backedge_count_by_context':dict(sorted(percontext.items())),
                  'dynamic_observed':bool(perthread),'parent':None,'children':[],
                  'type':'UNKNOWN','decision':'KEEP',
                  'classification_reason':'Structure alone does not establish compute or wait semantics'}
            fnloops.append(loop)
        for loop in fnloops:
            body=set(loop['body']);parents=[x for x in fnloops if body<set(x['body'])]
            if parents:
                parent=min(parents,key=lambda x:(len(x['body']),x['loop_id']))
                loop['parent']=parent['loop_id'];parent['children'].append(loop['loop_id'])
            descendants=set().union(*(set(x['body']) for x in fnloops if set(x['body'])<body)) if any(set(x['body'])<body for x in fnloops) else set()
            loop['own_blocks']=sorted(body-descendants)
        # Recursively strip single-entry headers to expose nested multi-entry
        # cyclic regions, without pretending they have a natural-loop header.
        pending=[reachable]
        while pending:
            subset=pending.pop()
            for component in _components(subset,succ,pred):
                cyclic=len(component)>1 or any(n in succ[n] for n in component)
                if not cyclic:continue
                starts={n for n in component if pred[n]-component}
                if entry in component:starts.add(entry)
                if len(starts)==1:
                    head=next(iter(starts))
                    if all(dominates(head,n) for n in component):
                        if component-{head}:pending.append(component-{head})
                        continue
                irreducible.append({'function':fn,'body':sorted(component),'entries':sorted(starts),
                                    'type':'UNKNOWN','decision':'KEEP','reason':'multi-entry or unresolved cyclic region'})
        loops.extend(fnloops)
    return {'schema_version':1,'binary_sha256':binary,'graph_model':'SCFG plus observed intraprocedural DCFG edges',
            'loops':sorted(loops,key=lambda x:(x['function'],x['header'])),
            'irreducible_cycles':irreducible,'unreachable_static_nodes':unreachable,
            'special_edge_records':len(special),'semantic_classification':'NOT_PERFORMED_BY_GRAPH_ANALYSIS'}


def main():
    p=argparse.ArgumentParser();p.add_argument('--scfg',type=Path,required=True);p.add_argument('--dcfg',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    result=analyze_dcfg(json.loads(a.scfg.read_text()),json.loads(a.dcfg.read_text()))
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({'loops':len(result['loops']),'irreducible':len(result['irreducible_cycles'])}))
if __name__=='__main__':main()
