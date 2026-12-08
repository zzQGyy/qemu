#!/usr/bin/env python3
"""Source maps -> selectable loop discovery -> targeted validation -> final maps.

The region/checkpoint continuation shares existing code. No historical maps,
compiler IR, source rewriting or AI-generated addresses are admission inputs.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import json
from pathlib import Path
import shutil
import subprocess
from types import SimpleNamespace

from pipeline_resume import (HERE, common, dump, execute, load, profile, sha, stage)
from elf_decode import parse_disassembly
from loop_inventory import discover_static, discover_observed
from poll_wait_candidates import discover_machine
from classify_loop_paths import classify_inventory
from audit_dynamic_maps import audit_dynamic_maps
from finalize_maps import finalize_maps, write_outputs
from make_loop_maps import generate_loop_maps
from canonical_boundary_map import build_boundary_inputs, write_boundary_inputs


def instruction_tables(text, binary_hash):
    rows=parse_disassembly(text)
    if not rows:raise ValueError('no executable instructions')
    functions=[];nodes=[]
    for ins in rows:
        pc=ins['pc'];end=pc+ins['size']
        if not functions or functions[-1][3]!=ins['function']:
            functions.append([pc,end,pc,ins['function']])
        else:functions[-1][1]=end
        nodes.append({'id':hex(pc),'begin':hex(pc),'end':hex(end),
            'function':hex(functions[-1][2]),'instruction_pcs':[hex(pc)],'terminator_pc':hex(pc)})
    return (''.join(f'{a:#x}\t{b:#x}\t{fn:#x}\n' for a,b,fn,_ in functions),
            {'binary_sha256':binary_hash,'nodes':nodes})


def verify_capture_code(capture,text):
    instructions={hex(i['pc']):i for i in parse_disassembly(text)}
    for node in capture['nodes']:
        ins=instructions.get(node['id'])
        if ins is None or node.get('size')!=ins['size'] or int(node.get('opcode','-1'),16)!=ins['opcode']:
            raise ValueError('executed bytes differ from final ELF at '+node['id'])


def require_review(path,expected):
    review=load(path)
    if review.get('blocking_findings')!=[] or review.get('map_modified_by_review') is not False:
        raise ValueError('read-only review blocks continuation')
    observed=review.get('input_sha256',{})
    if not expected or any(observed.get(p)!=digest or sha(p)!=digest for p,digest in expected.items()):
        raise ValueError('review missing, stale or incomplete input hashes')
    return review


def build_plugins(root):
    tools=root/'tools';tools.mkdir(parents=True,exist_ok=True)
    include=HERE.parents[1]/'include/plugins'
    flags=subprocess.check_output(['pkg-config','--cflags','--libs','glib-2.0'],text=True).split()
    for source,name in [('dcfg_collect.c','libdcfg.so'),('looppoint.c','libprofile-apply.so'),('validate_region.c','libvalidate.so')]:
        command=['gcc','-std=c11','-D_POSIX_C_SOURCE=200809L','-O2','-Wall','-Wextra','-Werror','-fPIC','-shared',f'-I{include}',
                 str(HERE/'frontend'/source),'-o',str(tools/name),*flags,'-lz']
        subprocess.run(command,check=True)
        dump(tools/(name+'.build.json'),{'command':command,'source_sha256':sha(HERE/'frontend'/source),'output_sha256':sha(tools/name)})
    shutil.copyfile(tools/'libprofile-apply.so',tools/'libprofile-canonical.so')


def collector_options(a,mapping,out,polls=None):
    result=f'{a.root}/tools/libdcfg.so,mode=instruction,functions={a.root}/functions.tsv,out={out},binary-hash={mapping["binary_sha256"]},roi-begin={mapping["roi_begin"]},roi-end={mapping["roi_end"]}'
    if polls:result+=f',polls={polls}'
    return result


def prepare(a):
    from run_static_maps import generate_workload
    from scfg import build_scfg
    w=a.workload;static=a.root/'static'/w
    code_files=[HERE/name for name in ['run_loop_pipeline.py','loop_inventory.py','cfg_graph.py','elf_decode.py',
        'scfg.py','poll_wait_candidates.py','compiler_poll_validation.py','classify_loop_paths.py',
        'run_static_maps.py','static_mark_map.py','static_filter_map.py','pipeline_resume.py',
        'qemu_roi_compare.py','single_region_cluster.py','summarize_dynamic_profile.py','audit_dynamic_maps.py','finalize_maps.py','make_loop_maps.py','canonical_boundary_map.py']]
    code_files.extend(p for p in (HERE/'frontend').rglob('*') if p.suffix in {'.c','.h'})
    code_identity={str(p):sha(p) for p in code_files}
    dump(a.root/'implementation.json',code_identity)
    stage(a.root,w,'SOURCE_ANALYSIS_RUNNING')
    generate_workload(None,a.source,load(a.rules),static,workload=w,discover_loopheads=False)
    mapping=load(static/'map-summary.json');image=load(a.image)
    firmware=Path(image['firmware']).resolve()
    if (image['binary_sha256']!=mapping['binary_sha256'] or sha(image['binary'])!=mapping['binary_sha256']
        or sha(firmware)!=image['firmware_sha256'] or image.get('harts')!=2):
        raise ValueError('source/ELF/image/two-hart contract mismatch')
    text=(static/'static-inputs/disassembly.txt').read_text()
    functions,model=instruction_tables(text,mapping['binary_sha256'])
    (a.root/'functions.tsv').write_text(functions)
    build_plugins(a.root)
    if not (static/'sync-operations.tsv').exists():(static/'sync-operations.tsv').write_text('')
    prepared=a.prior/'validation'/w;prepared_static=prepared/'static-v3'/w
    shutil.copytree(static,prepared_static)
    images=prepared/'images'/w;images.mkdir(parents=True)
    (images/'firmware.bin').symlink_to(firmware)
    image.update(firmware=str(firmware));dump(images/'image.json',image)
    base=prepared/'final'/w;base.mkdir(parents=True)
    shutil.copyfile(static/'static-filter-ranges.tsv',base/'filter-ranges.tsv')
    stage(a.root,w,'LOOP_DISCOVERY_RUNNING',method=a.loop_method)
    if a.loop_method=='scfg':
        graph=build_scfg(text,mapping['binary_sha256'])
        dump(a.root/'discovery/graph.json',graph);inventory=discover_static(graph)
    else:
        out=a.root/'discovery'
        opts=collector_options(a,mapping,out/'profile')
        command=common(a.qemu,a.tcg)+['-M','nemu','-bios',str(firmware),'-plugin',opts,'-serial','file:'+str(out/'uart.log')]
        rc=execute(command,out,'qemu')
        if rc or f'SPLASH_EXIT workload={w} wait_status=0' not in (out/'uart.log').read_text(errors='replace'):
            raise ValueError('DCFG discovery program did not complete normally')
        capture=load(out/'profile/dcfg.json')
        if capture['binary_sha256']!=mapping['binary_sha256']:raise ValueError('capture ELF hash mismatch')
        verify_capture_code(capture,text);inventory=discover_observed(capture)
    dump(a.root/'discovery/loops.json',inventory)
    candidates=discover_machine(inventory,text)
    dump(a.root/'probes/candidates.json',candidates)
    polls=a.root/'probes/poll-pcs.tsv'
    polls.write_text(''.join(f'{pc}\t{row["runtime_loop_id"]}\n' for row in candidates['candidates'] for pc in row['instruction_pcs']))
    # Stage-one static marks stay immutable. The profiling copy adds loop candidates.
    marks=load(static/'static-mark-map.json')
    marks['candidates'].extend({'type':'LOOP_HEAD','pc':r['header_pc'],'trigger':'before_instruction',
        'evidence':{'source':'uniform-loop-inventory','loop_id':r['loop_id'],
                    'function':r['function_name'],'backedge_sources':r['latch_pcs'],'dominates_latch':True}}
        for r in inventory['loops'] if r['structure']=='NATURAL_LOOP')
    dump(prepared_static/'static-mark-map.json',marks)
    stage(a.root,w,'DYNAMIC_VALIDATION_RUNNING',tasks=a.validation_repetitions)
    def validate(rep):
        out=a.root/'validate'/w/f'rep-{rep:03d}'/'dcfg'
        return profile(a,w,rep,'validate',extra_plugins=[collector_options(a,mapping,out,polls)])
    with ThreadPoolExecutor(max_workers=a.validation_repetitions) as pool:
        profiles=list(pool.map(validate,range(a.validation_repetitions)))
    events=[]
    for rep in range(a.validation_repetitions):
        directory=a.root/'validate'/w/f'rep-{rep:03d}'/'dcfg'
        capture=load(directory/'dcfg.json')
        if capture['binary_sha256']!=mapping['binary_sha256']:raise ValueError('validation ELF hash mismatch')
        verify_capture_code(capture,text);discover_observed(capture)
        with (directory/'poll-events.jsonl').open() as stream:events.append([json.loads(line) for line in stream])
    classification=classify_inventory(inventory,candidates,events)
    dump(a.root/'validation/loop-classification.json',classification)
    filters=load(static/'static-filter-map.json')
    audit=audit_dynamic_maps(filters,marks,profiles,region_length=10000000,max_marker_drift=.03,max_evidence_records=32)
    dump(a.root/'validation/map-audit.json',audit)
    base_result=finalize_maps(filters,audit,marks,{'binary_sha256':mapping['binary_sha256']})
    write_outputs(base_result,a.root/'maps/base-audited')
    final=generate_loop_maps(model,classification,marks,base_result['filter_map_text'])
    status={(r['pc'],r['trigger']):r['status'] for r in audit['mark_audit']}
    final_marks=final['mark_map']
    changed=final['filter_map_text']!=(static/'static-filter-ranges.tsv').read_text()
    for record in final_marks['candidates']:
        record['status']='UNKNOWN' if changed else status.get((record['pc'],record['trigger']),'UNKNOWN')
        record['stability_basis']='FILTER_CHANGED_REQUIRES_NEW_WORK_POSITION_EVIDENCE' if changed else 'targeted-validation-profiles'
    output=a.root/'maps/final';output.mkdir(parents=True)
    (output/'filter-ranges.tsv').write_text(final['filter_map_text']);dump(output/'mark-map.json',final_marks)
    shutil.copyfile(static/'sync-operations.tsv',output/'sync-operations.tsv')
    manifest={k:v for k,v in final.items() if k not in {'mark_map','filter_map_text'}}
    manifest.update(status='GENERATED_REQUIRES_READ_ONLY_REVIEW',filter_map_sha256=sha(output/'filter-ranges.tsv'),
                    mark_map_sha256=sha(output/'mark-map.json'),validation_repetitions=a.validation_repetitions)
    dump(output/'manifest.json',manifest)
    # Prepare the existing continuation format, without another apply run.
    shutil.copyfile(output/'filter-ranges.tsv',base/'filter-ranges.tsv')
    dump(prepared_static/'static-mark-map.json',final_marks)
    boundary_audit=copy.deepcopy(audit)
    if changed:
        for record in boundary_audit['mark_audit']:record['status']='UNKNOWN'
    boundary=build_boundary_inputs(final_marks,boundary_audit,profiles)
    # Exclude edges targeting removed/filtered ordinary loop marks.
    eligible={r['pc'] for r in final_marks['candidates'] if r['type']=='LOOP_HEAD'}
    boundary['loop_contexts']=[r for r in boundary['loop_contexts'] if r['pc'] in eligible]
    write_boundary_inputs(boundary,a.root/'boundaries'/w)
    evidence=[a.root/'discovery/loops.json',a.root/'probes/candidates.json',a.root/'validation/loop-classification.json',
              a.root/'validation/map-audit.json',output/'filter-ranges.tsv',output/'mark-map.json',output/'manifest.json',
              static/'static-filter-map.json',static/'static-mark-map.json',a.qemu,a.root/'tools/libdcfg.so',
              a.root/'tools/libprofile-apply.so',a.root/'tools/libprofile-canonical.so',prepared_static/'static-blocks.tsv',
              prepared_static/'map-summary.json',prepared_static/'static-mark-map.json',base/'filter-ranges.tsv',
              prepared_static/'sync-operations.tsv',a.root/'boundaries'/w/'boundary-map.json',
              a.root/'boundaries'/w/'stable-map.tsv',a.root/'boundaries'/w/'audit-markers.tsv',
              a.root/'boundaries'/w/'barrier-markers.txt',Path(mapping['binary']),firmware]
    for rep in range(a.validation_repetitions):
        d=a.root/'validate'/w/f'rep-{rep:03d}'
        evidence.extend([d/'dcfg/dcfg.json',d/'dcfg/poll-events.jsonl',d/'dynamic-profile.json',d/'identity.json'])
    if any(sha(p)!=digest for p,digest in code_identity.items()):raise ValueError('analysis implementation changed during run')
    evidence.extend(code_files+[a.root/'implementation.json',a.root/'functions.tsv',polls,a.image,a.rules,
                               prepared/'images'/w/'image.json'])
    required={str(p.resolve()):sha(p) for p in evidence}
    dump(a.root/'review-inputs.json',{'input_sha256':required,'instruction':'AI reviews evidence read-only; maps are generated only by scripts.'})
    receipt={'workload':w,'method':a.loop_method,'loops':len(inventory['loops']),
             'wait_candidates':len(candidates['candidates']),'confirmed_waits':sum(r['type']=='WAIT' for r in classification['loops']),
             'validation_profiles':[str(a.root/'validate'/w/f'rep-{i:03d}'/'dynamic-profile.json') for i in range(a.validation_repetitions)],
             'required_review_inputs':required,'filter_changed':changed}
    dump(a.root/'maps-stage.json',receipt)
    stage(a.root,w,'MAPS_GENERATED',**{k:receipt[k] for k in ['loops','wait_candidates','confirmed_waits']})
    return receipt


def continue_pipeline(a,receipt):
    if a.through=='maps':return receipt
    review_path=a.review or a.root/'reviews'/f'{a.workload}.json'
    if not review_path.is_file():
        stage(a.root,a.workload,'BLOCKED_READ_ONLY_REVIEW',review_inputs=str(a.root/'review-inputs.json'))
        return {'status':'BLOCKED_READ_ONLY_REVIEW','review_inputs':str(a.root/'review-inputs.json')}
    review=require_review(review_path,receipt['required_review_inputs'])
    dump(a.root/'reviews'/f'{a.workload}.json',review)
    boundary=a.root/'boundaries'/a.workload
    canonical_receipt=a.root/'canonical-stage.json'
    if canonical_receipt.exists():
        saved=load(canonical_receipt)
        if saved['repetitions']!=a.region_repetitions:raise ValueError('canonical repetition contract changed')
        if any(sha(p)!=digest for p,digest in saved['inputs'].items()):raise ValueError('canonical evidence changed')
        dirs=[Path(p) for p in saved['directories']]
    else:
        stage(a.root,a.workload,'CANONICAL_RUNNING',tasks=a.region_repetitions)
        with ThreadPoolExecutor(max_workers=a.region_repetitions) as pool:
            dirs=list(pool.map(lambda i:profile(a,a.workload,i,'canonical',boundary),range(a.region_repetitions)))
        files=[p for d in dirs for p in [d/'profile/looppoint-regions.jsonl',d/'profile/boundary-selections.jsonl',
            d/'identity.json',d/'qemu.process.json',d/'uart.log']]
        dump(canonical_receipt,{'repetitions':a.region_repetitions,'directories':[str(d) for d in dirs],
             'inputs':{str(p):sha(p) for p in files}})
    from pipeline_resume import complete_from_profiles
    return complete_from_profiles(a,a.workload,dirs,stop_after=a.through)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,required=True);p.add_argument('--workload',required=True)
    p.add_argument('--source',type=Path);p.add_argument('--image',type=Path)
    p.add_argument('--rules',type=Path,default=HERE/'map_rules.json');p.add_argument('--qemu',type=Path,required=True)
    p.add_argument('--loop-method',choices=['scfg','dcfg'],default='dcfg')
    p.add_argument('--validation-repetitions',type=int,default=2);p.add_argument('--region-repetitions',type=int,default=1)
    p.add_argument('--through',choices=['maps','regions','checkpoints','performance'],default='maps')
    p.add_argument('--restorer',type=Path);p.add_argument('--performance-backend',type=Path);p.add_argument('--review',type=Path)
    p.add_argument('--tcg',choices=['single','multi'],default='single');p.add_argument('--resume',action='store_true')
    a=p.parse_args()
    if a.validation_repetitions<1 or a.region_repetitions<1:p.error('repetitions must be positive')
    if not a.resume and (not a.source or not a.image):p.error('--source and --image are required for a new run')
    if a.through in {'checkpoints','performance'} and not a.restorer:p.error('--restorer required for checkpoint stages')
    for key in ['root','source','image','rules','qemu','restorer','review','performance_backend']:
        if getattr(a,key,None):setattr(a,key,getattr(a,key).resolve())
    a.prior=a.root/'inputs'
    if not a.qemu.is_file():p.error('QEMU executable missing')
    if not a.resume:
        a.root.mkdir(parents=True,exist_ok=False)
        dump(a.root/'contract.json',{k:str(v) if isinstance(v,Path) else v for k,v in vars(a).items()})
    elif load(a.root/'contract.json')['workload']!=a.workload:p.error('workload differs from original run')
    dump(a.root/'run-contract.json',{'qemu':str(a.qemu),'qemu_sha256':sha(a.qemu),'restorer':str(a.restorer) if a.restorer else None,'harts':2,'tcg':a.tcg,'region_repetitions':a.region_repetitions})
    try:
        receipt=load(a.root/'maps-stage.json') if a.resume else prepare(a)
        result=continue_pipeline(a,receipt);dump(a.root/'result.json',result);print(json.dumps({k:v for k,v in result.items() if k not in {'required_review_inputs','validation_profiles'}},indent=2))
    except Exception as error:
        stage(a.root,a.workload,'FAIL',error=repr(error));raise
if __name__=='__main__':main()
