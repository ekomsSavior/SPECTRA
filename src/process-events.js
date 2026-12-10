/* Local event-log analysis. No host capture or execution. */
(function(root){
'use strict';
const R=root.SpectraRecording||(typeof require==='function'?require('./recording.js'):null),S=root.SpectraStream||(typeof require==='function'?require('./stream.js'):null);
const check=(v,m)=>{if(!v)throw Error(m);};
async function* csv(source,{signal}={}){
 check(source instanceof Blob&&source.size<=64*1024*1024,'CSV input cap: 64 MiB.');
 const prefix=new Uint8Array(await source.slice(0,3).arrayBuffer()),encoding=prefix[0]===255&&prefix[1]===254?'utf-16le':prefix[0]===254&&prefix[1]===255?'utf-16be':'utf-8';
 const decoder=new TextDecoder(encoding,{fatal:true});let row=[],field='',quoted=false,afterQuote=false,cr=false,first=true,rowSize=0;
 function add(){check(field.length<=16384,'CSV field cap: 16,384 characters.');row.push(field);field='';check(row.length<=64,'CSV column cap: 64.');}
 for(let at=0;at<=source.size;at+=65536){S.abort(signal);const text=decoder.decode(at<source.size?await source.slice(at,at+65536).arrayBuffer():undefined,{stream:at+65536<source.size});
  for(const c of text){if(first){first=false;if(c==='\ufeff')continue;}if(cr){cr=false;if(c==='\n')continue;}rowSize++;check(rowSize<=65536,'CSV row cap: 65,536 characters.');
   if(quoted){if(c==='"'){quoted=false;afterQuote=true;}else field+=c;}
   else if(afterQuote&&c==='"'){field+='"';quoted=true;afterQuote=false;}
   else if(c===','){add();afterQuote=false;}
   else if(c==='\n'||c==='\r'){add();if(row.length>1||row[0]!=='')yield row;row=[];rowSize=0;afterQuote=false;cr=c==='\r';}
   else if(c==='"'){check(!field&&!afterQuote,'Unexpected quote in CSV field.');quoted=true;}
   else{check(!afterQuote,'Unexpected character after quoted CSV field.');field+=c;}
   check(field.length<=16384,'CSV field cap: 16,384 characters.');
  }
  if(at+65536>=source.size)break;
  // UI remains cancellable between bounded input chunks.
  await new Promise(resolve=>setTimeout(resolve,0));
 }
 check(!quoted,'Truncated quoted CSV field.');if(row.length||field||afterQuote){add();yield row;}
}
async function procmon(source,store,{signal}={}){
 const digest=await S.digest(source,{signal});let header=null,w=null,count=0;
 try{for await(const row of csv(source,{signal})){S.abort(signal);if(!header){header=row;check(new Set(header).size===header.length,'Duplicate CSV column names.');for(const key of ['Time of Day','Process Name','PID','Operation','Path','Result','Detail'])check(header.includes(key),'Use a Process Monitor CSV export with English columns including '+key+'.');
   w=await R.Writer.create(store,{schema:R.SCHEMA,type:'header',replayable:false,origin:'external',sample:{name:(source.name||'procmon.csv').slice(0,240),bytes:source.size,sha256:digest.sha256},engine:null,cpu:'unknown',environment:'procmon-csv',createdAt:new Date().toISOString(),startStep:0,budget:{bytes:R.MAX_BYTES,records:R.MAX_RECORDS,instructions:100000},external:{format:'procmon-csv',sourceSha256:digest.sha256,sourceBytes:source.size,columns:header,sampleIdentity:'Unknown: hash identifies the CSV, not an executable.',documentation:'https://learn.microsoft.com/en-us/sysinternals/downloads/procmon',semantics:'File order retained. Raw time-of-day is not a global timestamp. PID reuse and process lifetime are not inferred; CSV may omit stacks and filtered-out events.'}});continue;}
  check(row.length===header.length,'CSV row has a different number of columns.');check(++count<=100000,'CSV event cap: 100,000.');const columns=Object.fromEntries(header.map((key,i)=>[key,row[i]]));
  for(const key of ['PID','TID'])if(columns[key]!==undefined&&columns[key]!=='')check(/^\d{1,10}$/.test(columns[key])&&Number(columns[key])<=0xffffffff,'Invalid '+key+' in CSV.');
  check(w.add('external',count,{format:'procmon-csv',kind:'process-event',sourceOrdinal:count,columns}),'Imported events exceed the recording budget.');await w.flush();
 }check(w,'CSV is empty.');await w.finish('imported');w.meta.imported=true;w.meta.complete=false;w.meta.gaps.push({reason:'Imported CSV observations are unverified; omitted events, stacks and process lifetimes cannot be recovered.'});await store.update(w.id,w.meta);return {id:w.id,...w.meta};
 }catch(e){if(w)await store.remove(w.id).catch(()=>{});throw e;}
}
function fields(r){const d=r.data||{},c=d.columns||{},e=d.event||{};return {process:c['Process Name']??e.name??'',pid:c.PID??e.pid??'',tid:c.TID??d.thread??e.tid??'',operation:c.Operation??d.api??d.name??d.kind??r.kind,path:c.Path??d.path??'',result:c.Result??d.result??d.behavior??'',detail:c.Detail??d.detail??'',time:c['Time of Day']??e.ts??'',sequence:r.seq};}
function query(value={}){const out={};for(const key of ['process','pid','tid','operation','path','result','text']){const v=value[key]??'';check(typeof v==='string'&&v.length<=256,'Event filter cap: 256 characters per field.');out[key]=v.trim().toLowerCase();}return out;}
function matches(r,value){const f=fields(r);return Object.entries(value).every(([k,v])=>!v||(k==='text'?JSON.stringify(r).toLowerCase().includes(v):k==='pid'||k==='tid'?String(f[k])===v:String(f[k]).toLowerCase().includes(v)));}
async function page(store,id,{filter={},offset=0,limit=100,signal}={}){const q=query(filter);check(Number.isInteger(offset)&&offset>=0&&Number.isInteger(limit)&&limit>=1&&limit<=200,'Invalid event page.');let count=0;const rows=[];for await(const r of R.records(store,id)){S.abort(signal);if(matches(r,q)){if(count>=offset&&rows.length<limit)rows.push(r);count++;}}return {rows,matches:count,offset,filter:q};}
root.SpectraProcessEvents={csv,procmon,fields,query,matches,page};if(root.SpectraTraceAdapters)root.SpectraTraceAdapters.procmon=procmon;if(typeof module!=='undefined')module.exports=root.SpectraProcessEvents;
})(globalThis);
