import json
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import run_loop_pipeline as api
from test_loop_inventory import ASM,HASH,capture

class PipelineContract(unittest.TestCase):
    def test_instruction_tables_need_no_cfg_and_match_elf_bytes(self):
        functions,model=api.instruction_tables(ASM,HASH)
        self.assertEqual(functions,'0x1000\t0x100c\t0x1000\n')
        data=capture()
        for row in data["nodes"]:
            row["opcode"]={"0x1000":"0x00052303","0x1004":"0xfe030ee3","0x1008":"0x00008067"}[row["id"]]
            row["size"]=4
        api.verify_capture_code(data,ASM)
        bad=data;bad['nodes'][0]['opcode']='0xffffffff'
        with self.assertRaises(ValueError):api.verify_capture_code(bad,ASM)
    def test_read_only_review_cannot_omit_required_inputs_or_modify_maps(self):
        with tempfile.TemporaryDirectory() as directory:
            file=Path(directory)/'map';file.write_text('map')
            expected={str(file):api.sha(file)}
            review=Path(directory)/'review.json'
            review.write_text(json.dumps({'blocking_findings':[],'map_modified_by_review':False,'input_sha256':{}}))
            with self.assertRaises(ValueError):api.require_review(review,expected)
            review.write_text(json.dumps({'blocking_findings':[],'map_modified_by_review':False,'input_sha256':expected}))
            api.require_review(review,expected)
            file.write_text('changed')
            with self.assertRaises(ValueError):api.require_review(review,expected)

class SingleCanonicalComparison(unittest.TestCase):
    def test_one_canonical_run_is_sufficient_for_weighted_work_comparison(self):
        from qemu_roi_compare import compare_workload
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);qemu=root/'qemu';qemu.write_bytes(b'identity')
            def write(path,data):
                path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(data))
            write(root/'clusters/x/looppoint.json',{'0':{'multiplier':2}})
            write(root/'replay/x/summary.json',{'endpoint_exit_pass':True,'results':[
                {'representative':'0','rep':i,'effective_work':50} for i in range(2)]})
            profile=root/'canonical/x/rep-000/profile/looppoint-regions.jsonl';profile.parent.mkdir(parents=True)
            profile.write_text(json.dumps({'type':'region','work':[50,50]})+'\n'+
                               json.dumps({'type':'complete','roi_end_seen':True,'work':100})+'\n')
            write(profile.parent.parent/'identity.json',{'qemu_sha256':api.sha(qemu)})
            write(root/'run-contract.json',{'qemu':str(qemu)})
            for i in range(2):write(root/f'replay/x/0/rep-{i:03d}/qemu.command.json',[str(qemu)])
            result=compare_workload(root,'x',canonical_repetitions=1)
            self.assertEqual(result['independent_full_roi_runs'],1)
            self.assertEqual(result['relative_error_vs_full_roi_mean'],0)

class SourceMarkScope(unittest.TestCase):
    def test_source_stage_can_skip_all_loop_discovery(self):
        from unittest.mock import patch
        from static_mark_map import build_mark_map
        with patch('static_mark_map.discover_loop_headers',side_effect=AssertionError('loop discovery must be separate')):
            marks=build_mark_map(binary='x',binary_sha256=HASH,headers=None,
                barriers={'binary_sha256':HASH,'markers':[]},disassembly=ASM,discover_loopheads=False)
        self.assertFalse(any(r['type']=='LOOP_HEAD' for r in marks['candidates']))

if __name__=='__main__':unittest.main()
