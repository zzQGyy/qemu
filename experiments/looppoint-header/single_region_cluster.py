"""Identity cluster for a complete profile containing exactly one region."""
from pathlib import Path
import json
import shutil
import sys

MIDDLE=Path('/nfs/home/zhengzhongqiang/WorkL3Prefetch/minjie-playground-looppoint/scripts/checkpoint')
sys.path.insert(0,str(MIDDLE))
from looppoint_middle import validate_middle_input,sha256
from looppoint_metadata import write_metadata,write_simpoint_bbv,build_profile_report


def cluster_single_region(profile,output,workload):
    profile=Path(profile);output=Path(output);rows=validate_middle_input(profile)
    if len(rows)!=1:raise ValueError('identity cluster requires exactly one region')
    output.mkdir(parents=True,exist_ok=False)
    archived=output/'looppoint-regions.jsonl';shutil.copy2(profile,archived)
    if sha256(profile)!=sha256(archived):raise ValueError('profile changed during copy')
    (output/'simpoints0').write_text('0 0\n');(output/'weights0').write_text('1 0\n');(output/'labels0').write_text('0 0\n')
    features=write_simpoint_bbv(rows,output/'simpoint_bbv.gz')
    (output/'feature-map.json').write_text(json.dumps(features,indent=2)+'\n')
    meta=write_metadata(archived,output/'simpoints0',output/'weights0',output/'looppoint.json',output/'looppoint.targets.tsv',labels_path=output/'labels0',warmup_regions=0)
    (output/'looppoint-profile-report.json').write_text(json.dumps(build_profile_report(archived,meta),indent=2)+'\n')
    result={'status':'PASS','workload':workload,'profile_regions':1,'representatives':1,'unique_w_checkpoints':1,
        'warmup_regions':0,'weight_sum':1.0,'max_weight':1.0,'targets':str(output/'looppoint.targets.tsv'),
        'clustering':'identity_single_region; full covered ROI, no sampling reduction',
        'source_profile_sha256':sha256(profile),'representative_map':meta}
    (output/'summary.json').write_text(json.dumps(result,indent=2)+'\n')
    return result
