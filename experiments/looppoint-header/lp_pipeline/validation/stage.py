"""Stage 3: machine candidates, targeted capture and deterministic validation."""
from concurrent.futures import ThreadPoolExecutor
import json
from lp_pipeline.validation.candidates import discover_machine
from lp_pipeline.validation.classify import classify_inventory
from lp_pipeline.graphs.elf import verify_capture_code
from lp_pipeline.graphs.inventory import discover_observed
from lp_pipeline.execution.runtime import collector_options
from lp_pipeline.files import load, dump
from pipeline_resume import profile, stage

def validate_loops(a,ctx):
    w=a.workload
    static,prepared_static=ctx.static,ctx.prepared_static
    inventory,text,mapping=ctx.inventory,ctx.text,ctx.mapping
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
    ctx.candidates,ctx.polls,ctx.marks=candidates,polls,marks
    ctx.profiles,ctx.classification=profiles,classification
    return ctx
