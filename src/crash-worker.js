'use strict';
const C=SpectraCrash,P=SpectraPdb;let dump=null,bindings=new Map(),symbolBytes=0,identity=null;
const hash=async b=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',b)),v=>v.toString(16).padStart(2,'0')).join('');
function summary(){return {name:identity.name,sha256:identity.sha256,size:dump.bytes.length,architecture:dump.architecture,system:dump.system,exception:dump.exception,description:C.exceptionSummary(dump),warnings:dump.warnings,streams:dump.streams,modules:dump.modules,threads:dump.threads,ranges:dump.ranges.map(({start,size,offset,source})=>({start,size,offset,source})),memoryInfo:dump.memoryInfo};}
function labelFrames(thread){const s=C.frameChain(dump,thread);return {...s,frames:s.frames.map(f=>({...f,symbol:P.resolve(dump,bindings,f.pc)}))};}
self.onmessage=async e=>{const {id,op,data}=e.data;try{let result;
 if(op==='open'){const next=C.parseDump(data.buffer),sha256=await hash(next.bytes);dump=next;bindings=new Map();symbolBytes=0;identity={name:String(data.name).slice(0,512),sha256};result=summary();}
 else{if(!dump)throw Error('Open a minidump first.');
  if(op==='memory')result={...C.readMemory(dump,data.address,data.size),symbol:P.resolve(dump,bindings,data.address)};
  else if(op==='stack')result=labelFrames(data.thread);
  else if(op==='pdb'){const m=dump.modules.find(m=>m.index===data.module);if(!m)throw Error('Select a recorded module.');if(bindings.has(m.index))throw Error('This module already has a PDB. Clear symbols to replace it.');if(symbolBytes+data.buffer.byteLength>64*1024*1024)throw Error('Total PDB input budget is 64 MiB. Clear symbols first.');const p=P.parsePdb(data.buffer);P.matches(m,p,dump.architecture);p.sha256=await hash(data.buffer);p.file=String(data.name).slice(0,512);bindings.set(m.index,p);symbolBytes+=data.buffer.byteLength;result={module:m.index,identity:p.identity,sha256:p.sha256,file:p.file,symbolCount:p.symbols.length,...P.typeChoices(p),warnings:p.warnings};}
  else if(op==='clearSymbols'){bindings.clear();symbolBytes=0;result={};}
  else if(op==='typed'){const p=bindings.get(data.module);if(!p)throw Error('Load an identity-matched PDB for this module first.');result=P.typed(dump,p,data.type,data.address);}
  else if(op==='symbols'){const p=bindings.get(data.module),q=String(data.query||'').toLowerCase().slice(0,256);if(!p)throw Error('No matched PDB for this module.');const m=dump.modules[data.module],hits=p.symbols.filter(s=>!q||s.name.toLowerCase().includes(q));result={total:hits.length,rows:hits.slice(0,200).map(s=>({...s,address:C.hx(m.base+BigInt(s.rva))}))};}
  else if(op==='report'){result={schema:'spectra.crash-inspection.v1',kind:'read-only snapshot observations',snapshot:summary(),symbols:[...bindings].map(([module,p])=>({module,file:p.file,sha256:p.sha256,identity:p.identity,warnings:p.warnings})),stacks:dump.threads.slice(0,128).map(t=>({thread:t.id,...labelFrames(t.id)})),limits:'No execution/replay. Frame-pointer entries are candidates, not metadata-unwound frames. Missing memory is not zero. PDB identity matching is not file authenticity. Report is not a restorable workspace. First 128 thread stacks included.'};}
  else throw Error('Unsupported crash-inspection request.');
 }self.postMessage({id,result});
 }catch(error){self.postMessage({id,error:error.message||'Crash inspection failed.'});}};
