/* Portable routine histories are untrusted recipes until every boundary replays. */
(function(root){
'use strict';
const H=root.SpectraHistory||(typeof require==='function'?require('./history.js'):null),X=root.SpectraExperiments||(typeof require==='function'?require('./experiments.js'):null);
const check=(x,m)=>{if(!x)throw Error(m);},hash=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),copy=x=>JSON.parse(JSON.stringify(x));
function validate(v){
 check(v&&v.schema==='spectra-routine-history-v1','Unsupported routine-history version.');
 check(new TextEncoder().encode(JSON.stringify(v)).length<=H.MAX_BYTES,'Routine history exceeds 4 MiB.');
 check(hash(v.sha256)&&typeof v.engine==='string'&&v.engine.length<=128,'Invalid sample or engine identity.');
 check(v.options&&['x86','x64'].includes(v.options.mode)&&(v.options.environment||'routine')==='routine','Only x86/x64 bare-routine histories are admitted.');
 check(Array.isArray(v.boundaries)&&v.boundaries.length>=1&&v.boundaries.length<=H.MAX_ACTIONS+1,'Invalid history boundary count.');
 check(Number.isInteger(v.budget)&&v.budget>=v.boundaries.length-1&&v.budget>=1&&v.budget<=H.MAX_ACTIONS,'Invalid history budget.');
 let edits=0,patchBytes=0;
 const boundaries=v.boundaries.map((b,i)=>{check(b&&hash(b.digest),'Invalid boundary digest.');if(!i){check(b.action===null,'Initial boundary cannot contain an action.');return {digest:b.digest,action:null};}
  const a=b.action;check(a&&['step','register','patch'].includes(a.kind),'Unknown history action.');let action={kind:a.kind};
  if(a.kind==='register'){edits++;check(typeof a.name==='string'&&/^[A-Z0-9_]{1,8}$/.test(a.name)&&typeof a.value==='string'&&/^(?:0x[0-9a-f]{1,16}|\d{1,20})$/i.test(a.value),'Invalid history register edit.');action={kind:a.kind,name:a.name,value:a.value};}
  if(a.kind==='patch'){edits++;check(Number.isSafeInteger(a.address)&&a.address>=0&&Array.isArray(a.bytes)&&a.bytes.length>0&&a.bytes.length<=4096&&a.bytes.every(x=>Number.isInteger(x)&&x>=0&&x<=255),'Invalid history memory edit.');patchBytes+=a.bytes.length;action={kind:a.kind,address:a.address,bytes:[...a.bytes]};}
  return {digest:b.digest,action};
 });
 check(edits<=200&&patchBytes<=819200,'History edit budget exceeded.');
 return {schema:v.schema,sha256:v.sha256,engine:v.engine,options:copy(v.options),budget:v.budget,boundaries};
}
function capture(h,sha256,options,engine=X.ENGINE){check(!h.pending&&!h.failed,'Finish a valid history action before exporting.');return validate({schema:'spectra-routine-history-v1',sha256,engine,options,budget:h.budget,boundaries:h.entries.map((e,i)=>({digest:e.digest,action:i?e.action:null}))});}
async function verify(value,source,make,progress=async()=>{}){
 const v=validate(value);check(v.sha256===source.sha256&&v.engine===(source.engine||X.ENGINE),'History needs the same sample SHA-256 and emulator build.');check(X.canonical(v.options)===X.canonical(source.options),'Initialize the same routine settings and recipe before verification.');
 let s=null,h=null,ok=false;
 try{await progress(0);s=make();h=await H.Timeline.start(s,source.options,make,v.budget);check(h.entries[0].digest===v.boundaries[0].digest,'Initial history state diverged.');
  for(let i=1;i<v.boundaries.length;i++){await progress(i-1);check(await h.perform(v.boundaries[i].action),'History budget ended before verification.');check(h.entries[i].digest===v.boundaries[i].digest,'History diverged at boundary '+i+'.');}
  await progress(v.boundaries.length-1);ok=true;return {session:s,history:h};
 }finally{if(!ok){h?.close();s?.close();}}
}
root.SpectraHistoryFile={validate,capture,verify};if(typeof module!=='undefined')module.exports=root.SpectraHistoryFile;
})(globalThis);
