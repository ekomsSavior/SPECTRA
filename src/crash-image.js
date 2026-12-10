/* Read-only PE identity, file-backed mappings and bounded Windows x64 unwind. */
(function(root){
'use strict';
const C=root.SpectraCrash||(typeof require==='function'?require('./crash.js'):null);
const {Reader,address,hx}=C,REG=['RAX','RCX','RDX','RBX','RSP','RBP','RSI','RDI','R8','R9','R10','R11','R12','R13','R14','R15'];
const nonvolatile=n=>[3,5,6,7,12,13,14,15].includes(n);
function check(ok,message){if(!ok)throw Error(message);}
function parseImage(bytes){
 const r=new Reader(bytes);check(r.u16(0)===0x5a4d,'Expected a PE executable or DLL.');const pe=r.u32(0x3c);check(r.u32(pe)===0x4550,'Invalid PE signature.');
 const count=r.u16(pe+6),optional=pe+24,optionalSize=r.u16(pe+20),magic=r.u16(optional),wide=magic===0x20b;
 check(wide||magic===0x10b,'Unsupported PE optional header.');check(count>0&&count<=96,'PE section budget exceeded.');check(optionalSize>=(wide?112:96),'Short PE optional header.');r.check(optional,optionalSize);
 const p={bytes:r.b,machine:r.u16(pe+4),timestamp:r.u32(pe+8),checksum:r.u32(optional+64),size:r.u32(optional+56),headers:r.u32(optional+60),base:wide?r.u64(optional+24):BigInt(r.u32(optional+28)),sections:[],identity:null,functions:[]};
 check(p.size>0&&p.size<=512*1024*1024&&p.headers<=p.size,'Invalid PE image extent.');r.check(0,p.headers);
 const table=optional+optionalSize;r.check(table,count*40);
 for(let i=0;i<count;i++){
  const o=table+i*40,s={rva:r.u32(o+12),size:Math.max(r.u32(o+8),r.u32(o+16)),raw:r.u32(o+20),rawSize:r.u32(o+16),flags:r.u32(o+36)};
  check(s.rva>=p.headers&&s.rva+s.size<=p.size,'PE section outside image or overlaps headers.');if(s.rawSize){check(s.raw>=p.headers,'PE raw section overlaps headers.');r.check(s.raw,s.rawSize);}p.sections.push(s);
 }
 const sorted=p.sections.slice().sort((a,b)=>a.rva-b.rva);for(let i=1;i<sorted.length;i++)check(sorted[i-1].rva+sorted[i-1].size<=sorted[i].rva,'Overlapping PE virtual sections.');
 const raw=p.sections.filter(s=>s.rawSize).sort((a,b)=>a.raw-b.raw);for(let i=1;i<raw.length;i++)check(raw[i-1].raw+raw[i-1].rawSize<=raw[i].raw,'Overlapping PE file sections.');
 const number=r.u32(optional+(wide?108:92)),directory=optional+(wide?112:96);check(number<=16&&directory+number*8<=optional+optionalSize,'Invalid PE data-directory count.');
 const dir=i=>i<number?{rva:r.u32(directory+i*8),size:r.u32(directory+i*8+4)}:{rva:0,size:0};
 const debug=dir(6);if(debug.size){check(debug.size%28===0&&debug.size/28<=256,'Invalid debug directory.');const dr=new Reader(readRva(p,debug.rva,debug.size));for(let o=0;o<dr.b.length;o+=28){if(dr.u32(o+12)!==2)continue;const size=dr.u32(o+16),offset=dr.u32(o+24),rva=dr.u32(o+20);check(size<=4096,'Oversized CodeView record.');r.check(offset,size);if(rva)check(fileOffset(p,rva,size)===offset,'CodeView RVA and file offset disagree.');const id=C.rsds(r,offset,size);if(id){check(!p.identity,'Multiple RSDS records are ambiguous.');p.identity=id;}}}
 const exception=dir(3);p.exception=exception;
 if(p.machine===0x8664&&exception.size){check(exception.size%12===0&&exception.size/12<=100000,'Invalid x64 runtime-function table.');const q=new Reader(readRva(p,exception.rva,exception.size));let end=0;for(let o=0;o<q.b.length;o+=12){const f={begin:q.u32(o),end:q.u32(o+4),unwind:q.u32(o+8),entryRva:exception.rva+o};check(f.begin>=end&&f.begin<f.end&&f.end<=p.size&&f.unwind<p.size&&f.unwind%4===0,'Unsorted, overlapping or invalid runtime-function entry.');check(executable(p,f.begin)&&executable(p,f.end-1),'Runtime function is outside executable sections.');p.functions.push(f);end=f.end;}}
 return p;
}
function fileOffset(p,rva,size=1){check(Number.isSafeInteger(rva)&&Number.isSafeInteger(size)&&rva>=0&&size>=0&&rva+size<=p.size,'RVA outside the image.');if(rva+size<=p.headers)return rva;const s=p.sections.find(s=>rva>=s.rva&&rva+size<=s.rva+s.rawSize);check(s,'Required image bytes are not file-backed.');return s.raw+rva-s.rva;}
function readRva(p,rva,size){const o=fileOffset(p,rva,size);return p.bytes.subarray(o,o+size);}
function executable(p,rva){return p.sections.some(s=>(s.flags&0x20000000)&&rva>=s.rva&&rva<s.rva+s.size);}
function matches(m,p,architecture){
 check(m.identity&&p.identity,'Both dump module and executable need an RSDS identity.');check(m.identity.guid.toLowerCase()===p.identity.guid.toLowerCase()&&m.identity.age===p.identity.age,'Executable RSDS GUID/age does not match the recorded module.');
 check(p.machine===({x86:0x14c,x64:0x8664,arm64:0xaa64})[architecture],'Executable machine does not match this dump context.');check(p.size===m.size,'Executable SizeOfImage differs from the recorded module.');check(p.timestamp===m.timestamp,'Executable timestamp differs from the recorded module.');if(m.checksum&&p.checksum)check(m.checksum===p.checksum,'Executable checksum differs from the recorded module.');return true;
}
function functionAt(p,rva){let lo=0,hi=p.functions.length;while(lo<hi){const mid=(lo+hi)>>1;if(p.functions[mid].begin<=rva)lo=mid+1;else hi=mid;}const f=p.functions[lo-1];return f&&rva<f.end?f:null;}
function unwindInfo(p,f,visited=new Set()){
 check(!visited.has(f.unwind)&&visited.size<16,'Cyclic or deep chained unwind metadata.');visited.add(f.unwind);
 const h=new Reader(readRva(p,f.unwind,4)),version=h.u8(0)&7,flags=h.u8(0)>>3,prolog=h.u8(1),count=h.u8(2),frame=h.u8(3)&15,frameOffset=(h.u8(3)>>4)*16;
 check(version===1,'Unsupported unwind version; no caller inferred.');check(!(flags&~7)&&!((flags&4)&&(flags&3)),'Invalid unwind flags.');check(!frame||nonvolatile(frame),'Invalid unwind frame register.');check(frame||!frameOffset,'Offset without a frame register.');check(prolog<=f.end-f.begin,'Prologue exceeds function extent.');
 const q=new Reader(readRva(p,f.unwind+4,Math.ceil(count/2)*4+(flags&4?12:flags&3?4:0))),ops=[];let last=256;
 for(let i=0;i<count;){const o=i*2,offset=q.u8(o),op=q.u8(o+1)&15,info=q.u8(o+1)>>4;check(offset<=prolog&&offset<=last,'Unordered unwind code offsets.');last=offset;let slots=1,value=null;
  if(op===0)check(nonvolatile(info),'Unsupported PUSH register in unwind metadata.');
  else if(op===1){check(info<=1,'Invalid large-allocation encoding.');slots=info?3:2;}
  else if(op===2)value=info*8+8;
  else if(op===3)check(info===0&&frame,'Invalid frame-register operation.');
  else if(op===4||op===5){check(nonvolatile(info),'Unsupported saved register.');slots=op===4?2:3;}
  else if(op===8||op===9){check(info>=6,'Volatile XMM unwind save is unsupported.');slots=op===8?2:3;}
  else throw Error('Unsupported unwind operation '+op+'; no caller inferred.');
  check(i+slots<=count,'Truncated unwind operand.');if(op===1)value=info?q.u32(o+2):q.u16(o+2)*8;else if(op===4||op===8)value=q.u16(o+2)*(op===8?16:8);else if(op===5||op===9)value=q.u32(o+2);
  if(value!==null)check(value<=64*1024*1024&&value%8===0,'Unwind stack extent exceeds the supported budget.');ops.push({offset,op,info,value});i+=slots;
 }
 let chain=null;if(flags&4){const o=Math.ceil(count/2)*4;chain={begin:q.u32(o),end:q.u32(o+4),unwind:q.u32(o+8)};check(chain.begin<chain.end&&chain.end<=p.size&&chain.unwind%4===0,'Invalid chained function.');chain=unwindInfo(p,chain,visited);check(chain.frame===frame&&chain.frameOffset===frameOffset,'Chained frame layouts disagree.');}
 return {begin:f.begin,end:f.end,prolog,frame,frameOffset,ops,chain,metadataRva:f.unwind,metadataSize:4+q.b.length};
}
function checkCapturedImage(d,m,p,rva,size){
 if(!size)return;const file=readRva(p,rva,size),captured=C.readMemory(d,m.base+BigInt(rva),size);
 check(!captured.ambiguous.length,'Captured code/metadata is conflicting; unwind stopped.');
 for(let i=0;i<size;i++)check(captured.values[i]===null||captured.values[i]===file[i],'Captured code/metadata differs from the attached executable; unwind stopped.');
}
// Decode only documented simple epilogues. This does not execute target code.
function epilogue(p,rva,f,registers,readStack,frame=null){
 const stop=Math.min(f.end,rva+96),code=new Reader(readRva(p,rva,stop-rva));let o=0,rsp=registers.RSP,regs={...registers},started=false;
 const have=n=>o+n<=code.b.length;
 if(have(4)&&code.u8(o)===0x48&&code.u8(o+1)===0x83&&code.u8(o+2)===0xc4){const n=code.v.getInt8(o+3);check(n>=0,'Negative epilogue stack adjustment.');rsp+=BigInt(n);o+=4;started=true;}
 else if(have(7)&&code.u8(o)===0x48&&code.u8(o+1)===0x81&&code.u8(o+2)===0xc4){const n=code.v.getInt32(o+3,true);check(n>=0&&n<=64*1024*1024,'Invalid epilogue stack adjustment.');rsp+=BigInt(n);o+=7;started=true;}
 else if(have(4)&&(code.u8(o)===0x48||code.u8(o)===0x49)&&code.u8(o+1)===0x8d){const modrm=code.u8(o+2),mod=modrm>>6,base=(modrm&7)+(code.u8(o)&1?8:0);if(((modrm>>3)&7)===4&&(mod===1||mod===2)&&(modrm&7)!==4){check(nonvolatile(base)&&regs[REG[base]]!==undefined&&(frame===null||frame===base),'Epilogue frame register is missing or differs from unwind metadata.');check(have(mod===1?4:7),'Truncated epilogue.');rsp=regs[REG[base]]+BigInt(mod===1?code.v.getInt8(o+3):code.v.getInt32(o+3,true));o+=mod===1?4:7;started=true;}}
 let pops=0;while(have(1)&&pops<8){let prefix=0;if(code.u8(o)===0x41&&have(2))prefix=1;const b=code.u8(o+prefix);if(b<0x58||b>0x5f)break;const n=b-0x58+(prefix?8:0);check(nonvolatile(n),'Unsupported epilogue pop.');regs[REG[n]]=readStack(rsp);rsp+=8n;o+=prefix+1;pops++;started=true;}
 if(have(1)&&(code.u8(o)===0xc3||(have(2)&&code.u8(o)===0xf3&&code.u8(o+1)===0xc3)))return {pc:readStack(rsp),sp:rsp+8n,registers:regs,kind:'x64 metadata / simple return epilogue'};
 if(started)throw Error('Epilogue-like sequence is incomplete or unsupported; no caller inferred.');
 if(have(1)&&[0xe9,0xeb,0xc2,0xff].includes(code.u8(0)))throw Error('Control-transfer epilogue classification is unsupported at this PC.');
 return null;
}
function unwind(d,images,threadId){
 const t=d.threads.find(t=>t.id===threadId),ex=d.exception?.threadId===threadId?d.exception:null,c=ex&&ex.context.pc!==null?ex.context:t?.context;
 if(!c||c.pc===null)return {frames:[],stop:'No captured control context.'};
 const frames=[{pc:c.pc,sp:c.sp,kind:ex&&c===ex.context?'exception context':'thread context'}];if(c.architecture!=='x64')return {frames,stop:'Metadata unwind currently supports x64 only. Select frame-pointer candidates for other contexts.'};if(!t||c.sp===null)return {frames,stop:'A captured thread stack descriptor is required.'};
 const start=t.stackStart,end=start+BigInt(t.stackSize),readStack=va=>{check(va>=start&&va+8n<=end&&va%8n===0n,'Required stack word is outside the captured thread stack or unaligned.');return C.word(d,va,8);};
 let regs=Object.fromEntries(Object.entries(c.registers).map(([k,v])=>[k,BigInt(v)])),pc=c.pc,sp=c.sp;const seen=new Set();
 try{for(let depth=0;depth<63;depth++){
  check(!seen.has(hx(pc)+':'+hx(sp)),'Cycle in unwind state.');seen.add(hx(pc)+':'+hx(sp));const lookup=depth&&pc?pc-1n:pc,mods=C.modulesAt(d,lookup);check(mods.length===1,'Instruction address has no unique recorded module.');const m=mods[0],p=images.get(m.index);check(p,'Attach the identity-matched executable for '+m.name+' to continue.');const lookupRva=Number(lookup-m.base),rva=Number(pc-m.base);check(executable(p,lookupRva),'Instruction address is outside an executable image section.');
  const f=functionAt(p,lookupRva);let next;regs.RSP=sp;
  if(!f){check(p.exception.size>0,'No runtime-function directory: leaf status is not established.');next={pc:readStack(sp),sp:sp+8n,registers:regs,kind:'x64 leaf candidate / no runtime-function entry'};}
  else{
   const info=unwindInfo(p,f);if(f.entryRva!==undefined)checkCapturedImage(d,m,p,f.entryRva,12);for(let part=info;part;part=part.chain){checkCapturedImage(d,m,p,part.metadataRva,part.metadataSize);checkCapturedImage(d,m,p,part.begin,part.prolog);}if(rva<f.end)checkCapturedImage(d,m,p,rva,Math.min(96,f.end-rva));next=rva<f.end&&rva-f.begin>=info.prolog?epilogue(p,rva,f,regs,readStack,info.frame):null;
   if(!next){let rsp=sp,restored={...regs},part=info,first=true;let frameEstablished=rva-info.begin>=info.prolog;for(let node=info;node;node=node.chain)if(node.ops.some(op=>op.op===3&&op.offset<=rva-node.begin))frameEstablished=true;let saveBase=sp;if(info.frame&&frameEstablished){check(regs[REG[info.frame]]!==undefined,'Required nonvolatile frame register was not captured.');saveBase=regs[REG[info.frame]]-BigInt(info.frameOffset);}while(part){const offset=first?rva-part.begin:Infinity;for(const op of part.ops){if(op.offset>offset)continue;if(op.op===0){restored[REG[op.info]]=readStack(rsp);rsp+=8n;}else if(op.op===1||op.op===2)rsp+=BigInt(op.value);else if(op.op===3){check(restored[REG[part.frame]]!==undefined,'Required nonvolatile frame register was not captured.');rsp=restored[REG[part.frame]]-BigInt(part.frameOffset);}else if(op.op===4||op.op===5)restored[REG[op.info]]=readStack(saveBase+BigInt(op.value));else if(op.op===8||op.op===9){readStack(saveBase+BigInt(op.value));readStack(saveBase+BigInt(op.value)+8n);}check(rsp>=start&&rsp<=end,'Unwind stack adjustment leaves the recorded stack.');}part=part.chain;first=false;}
    next={pc:readStack(rsp),sp:rsp+8n,registers:restored,kind:'x64 version-1 unwind metadata'};
   }
  }
  if(!next.pc)return {frames,stop:'Zero return address; unwind ended.'};check(next.sp>sp&&next.sp<=end,'Caller stack does not advance within the recorded stack.');
  pc=next.pc;sp=next.sp;regs=Object.fromEntries(Object.entries(next.registers).filter(([k])=>nonvolatile(REG.indexOf(k))));regs.RSP=sp;
  frames.push({pc,sp,kind:next.kind,module:m.index,imageSha256:p.sha256||null,provenance:'Captured stack bytes plus identity-matched executable metadata; file identity does not prove runtime code equality.'});
 }}catch(e){return {frames,stop:e.message};}return {frames,stop:'64-frame unwind budget reached.'};
}
const api={parseImage,fileOffset,readRva,executable,matches,functionAt,unwindInfo,epilogue,unwind};root.SpectraCrashImage=api;if(typeof module!=='undefined')module.exports=api;
})(globalThis);
