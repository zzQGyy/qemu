#!/usr/bin/env python3
"""Export final-RISC-V-ELF Static Control Flow Graph (SCFG).

Branches are decoded from instruction encodings, never symbol-address comments.
Calls, tail calls, returns and unresolved transfers retain explicit provenance.
"""
import argparse
from bisect import bisect_right
import hashlib
import json
from pathlib import Path
import re
import subprocess
from static_mark_map import _parse_disassembly, LABEL


def control(ins, previous=None):
    op,size=ins['opcode'],ins['size'];target=ins['target_pc'];kind='linear'
    if size==4:
        opcode,rd,rs1=op&0x7f,(op>>7)&31,(op>>15)&31
        if opcode==0x63:kind='branch'
        elif opcode==0x6f:kind='call' if rd in (1,5) else 'jump'
        elif opcode==0x67:
            imm=op>>20;imm=imm-4096 if imm&2048 else imm
            if rd==0 and rs1 in (1,5) and imm==0:kind='return';target=None
            else:
                kind='call' if rd in (1,5) else 'indirect'
                if previous and previous['pc']+previous['size']==ins['pc'] and previous['opcode']&0x7f==0x17 and (previous['opcode']>>7)&31==rs1:
                    high=previous['opcode']&0xfffff000;high=high-(1<<32) if high&(1<<31) else high
                    target=(previous['pc']+high+imm)&~1
        elif op==0x73:kind='system';target=None
        elif op==0x00100073:kind='trap';target=None
    elif size==2:
        quadrant,funct=op&3,(op>>13)&7
        if quadrant==1 and funct==5:kind='jump'
        elif quadrant==1 and funct in (6,7):kind='branch'
        elif quadrant==2 and funct==4 and op&0x7c==0:
            rs1=(op>>7)&31
            if op&0x1000:kind='call' if rs1 else 'trap';target=None
            else:kind='return' if rs1 in (1,5) else 'indirect';target=None
    return kind,target


def build_scfg(disassembly,binary_sha256):
    if not re.fullmatch('[0-9a-f]{64}',binary_sha256):raise ValueError('invalid ELF hash')
    instructions=_parse_disassembly(disassembly)
    if not instructions:raise ValueError('no executable instructions')
    labels={int(m.group(1),16):m.group(2) for line in disassembly.splitlines() if (m:=LABEL.match(line))}
    starts=sorted(labels);functions={}
    for ins in instructions:
        i=bisect_right(starts,ins['pc'])-1
        if i<0:raise ValueError('instruction without function label')
        functions.setdefault(starts[i],[]).append(ins)
    nodes=[];edges=[];transfers=[];unresolved=[];entries={}
    for entry,rows in sorted(functions.items()):
        fn=hex(entry);entries[fn]=hex(rows[0]['pc']);by_pc={x['pc']:x for x in rows}
        leaders={rows[0]['pc']};controls={};previous=None
        for ins in rows:
            kind,target=control(ins,previous);previous=ins;controls[ins['pc']]=(kind,target)
            nxt=ins['pc']+ins['size']
            if kind!='linear' and nxt in by_pc:leaders.add(nxt)
            if kind in {'branch','jump','indirect'} and target in by_pc:leaders.add(target)
        blocks=[];current=[]
        for ins in rows:
            if current and (ins['pc'] in leaders or current[-1]['pc']+current[-1]['size']!=ins['pc']):blocks.append(current);current=[]
            current.append(ins)
        if current:blocks.append(current)
        pc_to_block={ins['pc']:hex(block[0]['pc']) for block in blocks for ins in block}
        for block in blocks:
            begin=block[0]['pc'];last=block[-1];kind,target=controls[last['pc']];nxt=last['pc']+last['size'];src=hex(begin)
            nodes.append({'id':src,'begin':src,'end':hex(nxt),'function':fn,'function_name':labels[entry],
                'instruction_pcs':[hex(x['pc']) for x in block],'terminator_pc':hex(last['pc']),'terminator_kind':kind})
            def add(dst,edgekind):
                if dst in pc_to_block:edges.append({'src':src,'dst':pc_to_block[dst],'kind':edgekind})
                else:unresolved.append({'pc':hex(last['pc']),'function':fn,'kind':'target_not_an_instruction','target':hex(dst) if dst is not None else None})
            if kind=='linear':
                if nxt in by_pc:add(nxt,'fallthrough')
            elif kind=='branch':
                add(target,'branch')
                if nxt in by_pc:add(nxt,'fallthrough')
            elif kind in {'jump','indirect'}:
                if target in by_pc:add(target,'flow' if kind=='jump' else 'indirect_flow')
                elif target is not None:transfers.append({'pc':hex(last['pc']),'kind':'tail_call','target_pc':hex(target),'function':fn})
                else:unresolved.append({'pc':hex(last['pc']),'function':fn,'kind':'indirect_target_unknown'})
            elif kind=='call':
                if nxt in by_pc:add(nxt,'call_return')
                transfers.append({'pc':hex(last['pc']),'kind':'call','target_pc':hex(target) if target is not None else None,'function':fn})
            elif kind=='system':
                if nxt in by_pc:add(nxt,'call_return')
                transfers.append({'pc':hex(last['pc']),'kind':'system','function':fn})
            else:transfers.append({'pc':hex(last['pc']),'kind':kind,'function':fn})
    return {'schema_version':1,'graph_kind':'SCFG','binary_sha256':binary_sha256,'entries':entries,
            'nodes':nodes,'edges':edges,'transfers':transfers,'unresolved':unresolved,
            'coverage':'final ELF direct transfers; indirect targets explicitly unresolved'}


def export(binary,output,disassembly=None):
    binary=Path(binary);output=Path(output);output.mkdir(parents=True,exist_ok=False)
    text=Path(disassembly).read_text() if disassembly else subprocess.check_output(['riscv64-linux-gnu-objdump','-d',str(binary)],text=True)
    scfg=build_scfg(text,hashlib.sha256(binary.read_bytes()).hexdigest());scfg['binary']=str(binary.resolve())
    scfg['disassembly_sha256']=hashlib.sha256(text.encode()).hexdigest()
    (output/'scfg.json').write_text(json.dumps(scfg,indent=2)+'\n')
    (output/'blocks.tsv').write_text(''.join(f"{n['begin']}\t{n['end']}\t{n['function']}\n" for n in scfg['nodes']))
    (output/'instructions.tsv').write_text(''.join(f"{pc}\t{n['id']}\n" for n in scfg['nodes'] for pc in n['instruction_pcs']))
    return scfg


def main():
    p=argparse.ArgumentParser();p.add_argument('--binary',type=Path,required=True);p.add_argument('--disassembly',type=Path);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    d=export(a.binary,a.output,a.disassembly);print(json.dumps({'blocks':len(d['nodes']),'edges':len(d['edges']),'unresolved':len(d['unresolved'])}))
if __name__=='__main__':main()
