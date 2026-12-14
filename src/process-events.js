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
function fields(r){const d=r.data||{},c=d.columns||{},e=d.event||{};return {process:c['Process Name']??e.name??'',pid:c.PID??e.pid??'',tid:c.TID??d.thread??e.tid??'',operation:c.Operation??(typeof d.api==='string'?d.api.split('!').at(-1):d.api)??d.name??d.kind??r.kind,path:c.Path??d.path??'',result:c.Result??d.outcome??d.result??d.behavior??'',detail:c.Detail??d.detail??'',time:c['Time of Day']??e.ts??'',instance:d.processIndex||'',sequence:r.seq};}
function query(value={}){const out={};for(const key of ['process','pid','tid','operation','path','result','text','exclude','category','from','to','instance']){const v=value[key]??'';check(typeof v==='string'&&v.length<=256,'Event filter cap: 256 characters per field.');out[key]=v.trim().toLowerCase();if((key==='from'||key==='to')&&out[key])check(/^\d{1,10}$/.test(out[key]),'Sequence bounds must be unsigned decimal numbers.');if(key==='category'&&out[key])check(['file','registry','process','module','network','other'].includes(out[key]),'Unknown event category.');}return out;}
function category(r){const op=String(fields(r).operation).toLowerCase();if(/^reg/.test(op))return 'registry';if(/^(process|thread) |^(exitprocess|terminateprocess|getcurrentprocessid|getcurrentthreadid|exit|exit_group)$/.test(op))return 'process';if(/load image|^(loadlibrary|getmodulehandle)/.test(op))return 'module';if(/^(tcp|udp)/.test(op))return 'network';if(/file|directory|volume|^(open|openat|read|write|close|lseek|access|readlink|readv|writev)$/.test(op))return 'file';return 'other';}
function matches(r,value){const f=fields(r);return Object.entries(value).every(([k,v])=>!v||(k==='from'?r.seq>=Number(v):k==='to'?r.seq<=Number(v):k==='exclude'?!JSON.stringify(r).toLowerCase().includes(v):k==='category'?category(r)===v:k==='text'?JSON.stringify(r).toLowerCase().includes(v):k==='pid'||k==='tid'||k==='instance'?String(f[k])===v:String(f[k]).toLowerCase().includes(v)));}
async function page(store,id,{filter={},offset=0,limit=100,signal}={}){const q=query(filter);check(Number.isInteger(offset)&&offset>=0&&Number.isInteger(limit)&&limit>=1&&limit<=200,'Invalid event page.');let count=0;const rows=[];for await(const r of R.records(store,id)){S.abort(signal);if(matches(r,q)){if(count>=offset&&rows.length<limit)rows.push(r);count++;}}return {rows,matches:count,offset,filter:q};}
function review(value={}){
 check(value&&typeof value==='object'&&!Array.isArray(value),'Invalid event review.');
 const out={schema:'spectra-event-review-v1',filter:query(value.filter||{}),bookmarks:[]};
 check(value.schema===undefined||value.schema===out.schema,'Unsupported event review version.');
 check(value.bookmarks===undefined||Array.isArray(value.bookmarks)&&value.bookmarks.length<=256,'Event bookmark cap: 256.');
 if(value.moduleBindings!==undefined){check(Array.isArray(value.moduleBindings)&&value.moduleBindings.length<=64&&root.SpectraProcessXml,'Invalid module binding list.');out.moduleBindings=value.moduleBindings.map(root.SpectraProcessXml.binding);const ids=out.moduleBindings.map(b=>JSON.stringify([b.processIndex,b.path.toLowerCase(),b.base,b.size]));check(new Set(ids).size===ids.length,'Duplicate module binding.');}const seen=new Set();for(const b of value.bookmarks||[]){check(b&&Number.isSafeInteger(b.sequence)&&b.sequence>=0&&!seen.has(b.sequence),'Invalid or duplicate event bookmark.');seen.add(b.sequence);check(typeof b.note==='string'&&b.note.length<=4000,'Event note cap: 4,000 characters.');const item={sequence:b.sequence,note:b.note};if(b.link){check(/^[a-f0-9]{64}$/.test(b.link.sha256)&&/^0x[0-9a-f]{1,16}$/i.test(b.link.address),'Invalid analyst code link.');item.link={sha256:b.link.sha256,address:b.link.address};}out.bookmarks.push(item);}return out;
}
async function inventory(store,id,{signal}={}){const meta=await store.get(id);if(meta.header.external?.format==='procmon-xml'){check(root.SpectraProcessXml,'XML reader unavailable.');return root.SpectraProcessXml.inventory(store,id,{signal});}
 const instances=[],active=new Map(),categories={},operations=new Map();let total=0;
 for await(const r of R.records(store,id)){S.abort(signal);if(++total%512===0)await new Promise(resolve=>setTimeout(resolve,0));const f=fields(r),cat=category(r);categories[cat]=(categories[cat]||0)+1;operations.set(String(f.operation),(operations.get(String(f.operation))||0)+1);
 if(!/^\d+$/.test(String(f.pid)))continue;const pid=String(f.pid),op=String(f.operation).toLowerCase();let node=active.get(pid);
 if(op==='process start'||!node){check(instances.length<10000,'Process instance cap: 10,000.');const previous=node;node={id:instances.length,pid,name:String(f.process),first:r.seq,last:r.seq,start:op==='process start'?r.seq:null,exit:null,parent:null,parentEvidence:null,warnings:[],events:0};if(previous){previous.warnings.push('Another start appeared before an exit; boundary uncertain.');node.warnings.push('PID reused or duplicate start; previous lifetime uncertain.');}instances.push(node);active.set(pid,node);
 const parent=r.data?.columns?.['Parent PID'];if(op==='process start'&&/^\d+$/.test(parent||'')){const candidate=active.get(parent);node.parentEvidence={pid:parent,sequence:r.seq};if(candidate&&candidate!==node)node.parent=candidate.id;else node.warnings.push('Parent PID supplied, but its lifetime is unavailable.');}
 }
 node.last=r.seq;node.events++;if(node.name!==String(f.process)&&f.process&&!node.warnings.includes('Process name changed within this observed interval.'))node.warnings.push('Process name changed within this observed interval.');if(op==='process exit'){node.exit=r.seq;active.delete(pid);}
 }
 return {total,instances,categories,operations:[...operations].sort((a,b)=>b[1]-a[1]).slice(0,50),notice:'Observed file order only. No dates inferred. Intervals without Process Start are partial; parent links require an explicit Parent PID at Process Start. Filtered-out events and missing stacks cannot be recovered.'};
}
async function previousInstructionBytes(store,id,row,sha256,{signal}={}){
 S.abort(signal);const m=await store.get(id),M=root.SpectraMapping||(typeof require==='function'?require('./mapping.js'):null);
 check(m.header.origin==='spectra'&&m.header.sample.sha256===sha256,'Open the exact sample for this SPECTRA recording.');
 const previous=row?.data?.context?.previousInstruction;check(previous&&Number.isSafeInteger(previous.address)&&previous.address>=0&&Number.isSafeInteger(previous.step)&&previous.step<=row.step,'No usable preceding instruction was recorded for this event.');
 const events=[];let found=false,total=0;for await(const r of R.records(store,id)){S.abort(signal);if(++total%512===0)await new Promise(resolve=>setTimeout(resolve,0));if(r.seq>row.seq)break;if(r.kind==='mapping')events.push(r);if(r.seq===row.seq){check(R.json(r).toString()===R.json(row).toString(),'Selected event differs from the saved recording.');found=true;}}
 check(found,'Selected event is missing from this recording.');const ledger=M.history(m.header.sample,events,row.seq),result=M.resolve(ledger,'va',String(previous.address));
 check(result.hits.length===1&&result.hits[0].kind==='file-backed'&&result.hits[0].fileOffset!==null,'Preceding instruction has no unique original-file mapping.');
 const offset=BigInt(result.hits[0].fileOffset);check(offset<BigInt(m.header.sample.bytes)&&offset<=BigInt(Number.MAX_SAFE_INTEGER),'Recorded byte location is outside the sample.');
 return {offset:Number(offset),address:previous.address,step:previous.step,imported:!!m.imported,notice:'Original file bytes at the recorded preceding instruction. Runtime bytes may differ. This is not an unwound caller; imported observations remain unverified.'};
}
// Summarize observations without promoting model outcomes into host behavior.
async function nativeReport(store,id,{signal}={}){
 S.abort(signal);const m=await store.get(id);check(m.header.origin==='spectra','Choose a SPECTRA debugger recording, not an external capture.');check(m.status!=='recording','Stop or seal the recording before reviewing the browser run.');
 const counts={},activities=[],stops=[];let total=0,omitted=0,omittedStops=0,activityBytes=0,stopBytes=0,activityLimited=false,stopLimited=false;
 for await(const r of R.records(store,id)){S.abort(signal);if(++total%512===0)await new Promise(resolve=>setTimeout(resolve,0));counts[r.kind]=(counts[r.kind]||0)+1;
  if(r.kind==='windows'||r.kind==='lab'){const f=fields(r),item={sequence:r.seq,step:r.step,channel:r.kind,category:category(r),operation:f.operation,path:f.path,outcome:f.result,detail:f.detail,returnValue:r.data.result??null,context:r.data.context??null};const bytes=R.json(item).length;if(activities.length<1000&&!activityLimited&&activityBytes+bytes<=1048576){activities.push(item);activityBytes+=bytes;}else{activityLimited=true;omitted++;}}
  if(r.kind==='stop'&&(r.data.status==='unsupported'||r.data.status==='fault'||r.data.status==='budget')){const item={sequence:r.seq,...r.data},bytes=R.json(item).length;if(stops.length<100&&!stopLimited&&stopBytes+bytes<=262144){stops.push(item);stopBytes+=bytes;}else{stopLimited=true;omittedStops++;}}
 }
 return {schema:'spectra-native-investigation-v1',sample:m.header.sample,engine:m.header.engine,cpu:m.header.cpu,environment:m.header.environment,startStep:m.header.startStep,recording:{id,records:total,status:m.status,complete:m.complete,imported:!!m.imported,gaps:m.gaps},counts,activities,omittedActivities:omitted,activityBytes,stops,omittedStops,stopBytes,limits:{activityRecords:1000,activityBytes:1048576,stopRecords:100,stopBytes:262144},notice:'Browser-local emulator observations, not Windows/Linux host capture. Model outcomes do not prove behavior on a real OS. Recording begins after debugger initialization; loader activity before capture is not included. Only the recorded interval is covered; no missing stacks, threads, dependencies or APIs are inferred. Imported recordings remain unverified. This report is evidence, not replay state.'};
}
function experimentPlan(value){R.json(value,512*1024);check(value?.schema==='spectra-event-experiment-v1','Unsupported experiment plan version.');const analyst=review({bookmarks:[value.analyst]}).bookmarks[0];check(analyst.link,'Experiment plan needs a sample-bound code hypothesis.');check(value.event?.seq===analyst.sequence,'Event and bookmark sequence differ.');R.record(value.event,value.event.seq);check(value.debuggerSetup&&typeof value.debuggerSetup==='object'&&!Array.isArray(value.debuggerSetup)&&Object.keys(value.debuggerSetup).length<=64,'Invalid experiment setup.');for(const [key,v]of Object.entries(value.debuggerSetup)){check(/^(debug-|lab-)[a-z0-9-]+$/.test(key)&&(typeof v==='boolean'||typeof v==='string'&&v.length<=262144),'Invalid experiment setup field.');}return {schema:value.schema,analyst,event:value.event,debuggerSetup:value.debuggerSetup};}
async function saveReview(store,id,value){const m=await store.get(id);check(m.status!=='recording','Stop recording before saving review notes.');const before=R.json(m.header).length;m.header.analystReview=review(value);R.header(m.header);const bytes=m.bytes-before+R.json(m.header).length;check(bytes<=Math.min(m.header.budget.bytes,R.MAX_BYTES-R.MAX_LINE),'Review exceeds recording byte budget. Export notes separately or use a recording with room for review.');m.bytes=bytes;await store.update(id,m);return m;}
function linkedAddress(bookmark,sha256){check(bookmark?.link&&bookmark.link.sha256===sha256,'Open the exact sample selected for this analyst link.');const n=BigInt(bookmark.link.address);check(n<=BigInt(Number.MAX_SAFE_INTEGER),'Address exceeds this code/debugger navigation width.');return Number(n);}
root.SpectraProcessEvents={csv,procmon,nativeReport,previousInstructionBytes,fields,query,matches,page,category,review,inventory,linkedAddress,saveReview,experimentPlan};if(root.SpectraTraceAdapters)root.SpectraTraceAdapters.procmon=procmon;if(typeof module!=='undefined')module.exports=root.SpectraProcessEvents;
})(globalThis);
