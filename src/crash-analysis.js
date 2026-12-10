/* Bounded searches and comparisons over captured evidence, never an emulator. */
(function(root){
'use strict';
const C=root.SpectraCrash||(typeof require==='function'?require('./crash.js'):null),check=(v,m)=>{if(!v)throw Error(m);};
function pattern(kind,value,width=8){
 value=String(value);let b;
 if(kind==='hex'){check(/^(?:[0-9a-f]{2}\s*)+$/i.test(value.trim()),'Use complete hexadecimal byte pairs.');b=Uint8Array.from(value.match(/[0-9a-f]{2}/gi),s=>parseInt(s,16));}
 else if(kind==='text')b=new TextEncoder().encode(value);
 else if(kind==='utf16'){b=new Uint8Array(value.length*2);const v=new DataView(b.buffer);for(let i=0;i<value.length;i++)v.setUint16(i*2,value.charCodeAt(i),true);}
 else if(kind==='pointer'){check(width===4||width===8,'Pointer width must be 4 or 8 bytes.');let n=C.address(value);check(n<1n<<BigInt(width*8),'Pointer exceeds selected width.');b=new Uint8Array(width);for(let i=0;i<width;i++){b[i]=Number(n&255n);n>>=8n;}}
 else throw Error('Unknown memory search mode.');check(b.length>0&&b.length<=256,'Search pattern must contain 1–256 bytes.');return b;
}
function spans(d){const out=[];for(const r of d.ranges){const last=out.at(-1);if(last&&r.start<=last.end){if(r.end>last.end)last.end=r.end;}else out.push({start:r.start,end:r.end});}return out;}
function search(d,{kind,value,width=8,cursor='0x0',budget=1024*1024,limit=200,alignment=1}){
 check(Number.isInteger(budget)&&budget>=4096&&budget<=4*1024*1024,'Search pass budget must be 4 KiB–4 MiB.');check(Number.isInteger(limit)&&limit>=1&&limit<=500,'Search result budget must be 1–500.');check([1,4,8].includes(alignment),'Use alignment 1, 4 or 8.');
 const needle=pattern(kind,value,width),hits=[];let position=C.address(cursor),examined=0;
 for(const span of spans(d)){
  let at=position>span.start?position:span.start;if(at>=span.end)continue;
  while(at+BigInt(needle.length)<=span.end){
   const n=Number(span.end-at>4096n?4096n:span.end-at),m=C.readMemory(d,at,n),count=n-needle.length+1;
   for(let i=0;i<count;i++){
    if(examined>=budget||hits.length>=limit)return {hits,examined,next:C.hx(at+BigInt(i)),complete:false,meaning:'Exact matches in available, non-conflicting captured bytes.'};
    examined++;if((at+BigInt(i))%BigInt(alignment))continue;
    let yes=true;for(let j=0;j<needle.length;j++)if(m.values[i+j]!==needle[j]){yes=false;break;}
    if(yes)hits.push({address:C.hx(at+BigInt(i)),dumpOffset:m.origins[i],size:needle.length});
   }at+=BigInt(count);
  }position=span.end;
 }return {hits,examined,next:null,complete:true,meaning:'Exact matches in available, non-conflicting captured bytes.'};
}
function compare(a,b,va,size=256,rebase=true){
 va=C.address(va);check(Number.isInteger(size)&&size>=1&&size<=4096,'Comparison range is 1–4096 bytes.');let other=va,policy='same virtual address, no module identity assertion';
 if(rebase){const mods=C.modulesAt(a,va);check(mods.length===1&&mods[0].identity,'Select bytes within a uniquely identified source module.');const m=mods[0],hits=b.modules.filter(x=>x.identity&&x.identity.guid===m.identity.guid&&x.identity.age===m.identity.age&&x.size===m.size);check(hits.length===1,'Comparison needs one module with the same RSDS identity and image size.');check(va+BigInt(size)<=m.base+BigInt(m.size),'Comparison crosses the source module boundary.');other=hits[0].base+(va-m.base);policy='same RSDS identity and module RVA; identity is not authenticity';}
 const left=C.readMemory(a,va,size),right=C.readMemory(b,other,size),rows=[];let changed=0,missing=0;
 for(let i=0;i<size;i++){const x=left.values[i],y=right.values[i],status=x===null||y===null?'unavailable':x===y?'equal':'changed';if(status==='changed')changed++;if(status==='unavailable')missing++;rows.push({address:C.hx(va+BigInt(i)),otherAddress:C.hx(other+BigInt(i)),left:x,right:y,status});}
 return {rows,changed,missing,policy,leftAddress:C.hx(va),rightAddress:C.hx(other)};
}
const api={pattern,spans,search,compare};root.SpectraCrashAnalysis=api;if(typeof module!=='undefined')module.exports=api;
})(globalThis);
