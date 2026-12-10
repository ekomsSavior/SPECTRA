/* Portable crash notes and explicit local file inventory. No executable state. */
(function(root){
'use strict';
const HASH=/^[a-f0-9]{64}$/,check=(v,m)=>{if(!v)throw Error(m);};
function text(v,n){check(typeof v==='string'&&v.length<=n,'Crash text exceeds its budget.');return v;}
function va(v){check(typeof v==='string'&&/^0x[0-9a-f]{1,16}$/i.test(v),'Invalid crash address.');return v.toLowerCase();}
function file(f){check(f&&HASH.test(f.sha256)&&Number.isInteger(f.bytes)&&f.bytes>0&&f.bytes<=64*1024*1024,'Invalid crash file identity.');return {name:text(f.name,512),sha256:f.sha256,bytes:f.bytes};}
function validate(value){
 check(value&&value.schema==='spectra-crash-case-v1','Unsupported crash case version.');const snapshot=file(value.snapshot);
 check(Array.isArray(value.files)&&value.files.length<=128&&Array.isArray(value.bookmarks)&&value.bookmarks.length<=256,'Crash case collection limit exceeded.');
 const seen=new Set(),files=value.files.map(f=>{check(['image','pdb'].includes(f.kind)&&Number.isInteger(f.module)&&f.module>=0&&f.module<4096,'Invalid crash module binding.');const key=f.kind+':'+f.module;check(!seen.has(key),'Duplicate crash module binding.');seen.add(key);return {...file(f),kind:f.kind,module:f.module};});
 const bookmarks=value.bookmarks.map(b=>({address:va(b.address),label:text(b.label,128),comment:text(b.comment||'',4000),module:Number.isInteger(b.module)&&b.module>=0&&b.module<4096?b.module:null,type:Number.isInteger(b.type)&&b.type>=0&&b.type<=0xffffffff?b.type:null}));
 const out={schema:value.schema,snapshot,files,bookmarks,notes:text(value.notes||'',100000),selected:{address:va(value.selected?.address||'0x0'),thread:Number.isInteger(value.selected?.thread)&&value.selected.thread>=0&&value.selected.thread<=0xffffffff?value.selected.thread:null},origin:'imported or analyst-supplied observations; no execution or replay'};
 check(new TextEncoder().encode(JSON.stringify(out)).length<=2*1024*1024,'Crash case metadata cap: 2 MiB.');return out;
}
async function prepare(value,inputs,options={}){
 const m=validate(value),entries=[],members=[];check(inputs.length<=129,'Too many crash case files.');let total=0;const used=new Set();
 for(let i=0;i<inputs.length;i++){const input=inputs[i],key=input.kind+':'+(input.module??null);check(['dump','image','pdb'].includes(input.kind)&&!(input.kind==='dump'&&input.module!=null)&&!used.has(key),'Invalid or duplicate crash input.');used.add(key);const ref=input.kind==='dump'?m.snapshot:m.files.find(f=>f.kind===input.kind&&f.module===input.module);check(ref,'File is absent from the reviewed crash inventory.');check(input.source instanceof Blob&&input.source.size===ref.bytes,'Crash source size changed.');total+=input.source.size;check(total<=126*1024*1024,'Crash archive payload cap: 126 MiB.');const hash=await root.SpectraStream.digest(input.source,options);check(hash.sha256===ref.sha256,'Crash source hash changed.');const path='files/'+i+'.bin';members.push({path,kind:input.kind,module:input.module??null,sha256:ref.sha256,bytes:ref.bytes});entries.push({name:path,source:input.source});}
 entries.unshift({name:'crash-case.json',source:JSON.stringify({case:m,members})});return root.SpectraArchiveStream.prepare(entries,options);
}
async function inspect(source,options={}){
 const archive=await root.SpectraArchiveStream.inspect(source,options),byName=new Map(archive.entries.map(e=>[e.name,e])),entry=byName.get('crash-case.json');check(entry&&entry.bytes<=2*1024*1024,'Crash case manifest missing or oversized.');
 const data=JSON.parse(await entry.source.text()),m=validate(data.case);check(Array.isArray(data.members)&&data.members.length<=129,'Invalid crash file inventory.');const used=new Set(['crash-case.json']),keys=new Set(),files=[];
 for(const item of data.members){check(item&&/^files\/(?:0|[1-9][0-9]{0,2})\.bin$/.test(item.path)&&!used.has(item.path),'Invalid crash member path.');check(['dump','image','pdb'].includes(item.kind)&&!(item.kind==='dump'&&item.module!=null),'Invalid crash member kind.');const key=item.kind+':'+(item.module??null);check(!keys.has(key),'Duplicate crash member.');keys.add(key);const ref=item.kind==='dump'?m.snapshot:m.files.find(f=>f.kind===item.kind&&f.module===item.module),e=byName.get(item.path);check(ref&&e&&e.sha256===ref.sha256&&e.bytes===ref.bytes&&item.sha256===ref.sha256&&item.bytes===ref.bytes,'Crash archive identity mismatch.');used.add(item.path);files.push({...item,name:ref.name,source:e.source});}
 check(used.size===archive.entries.length,'Unexpected crash archive entries.');return {case:m,files};
}
root.SpectraCrashCase={validate,prepare,inspect};if(typeof module!=='undefined')module.exports=root.SpectraCrashCase;
})(globalThis);
