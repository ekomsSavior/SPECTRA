/* Recursive display is bounded and never follows pointers automatically. */
(function(root){
'use strict';
const C=root.SpectraCrash||(typeof require==='function'?require('./crash.js'):null),P=root.SpectraPdb||(typeof require==='function'?require('./pdb.js'):null);
function expand(d,p,id,va,{depth=3,maxRows=256}={}){
 if(!Number.isInteger(depth)||depth<0||depth>4||!Number.isInteger(maxRows)||maxRows<1||maxRows>256)throw Error('Typed expansion allows depth 0–4 and 1–256 rows.');
 const initial=P.typed(d,p,id,va),rows=[];let clipped=false;
 function walk(typeId,at,prefix,level,seen){const t=P.type(p,typeId);if(seen.has(typeId)||level>depth){clipped=true;return;}const chain=new Set(seen);chain.add(typeId);const result=P.typed(d,p,typeId,at);if(!result.complete)clipped=true;
  for(const row of result.rows){if(rows.length>=maxRows){clipped=true;return;}const path=prefix?prefix+'.'+row.name:row.name;rows.push({...row,path,level});const ft=P.type(p,row.type);
   if(['struct','union'].includes(ft.kind)&&row.status==='captured'&&level<depth)walk(row.type,C.address(row.address),path,level+1,chain);
   else if(ft.kind==='array'&&row.status==='captured'&&level<depth){const et=P.type(p,ft.element);if(['struct','union'].includes(et.kind)&&et.size&&ft.size%et.size===0){const n=ft.size/et.size;if(n>16)clipped=true;for(let i=0;i<Math.min(n,16)&&rows.length<maxRows;i++)walk(ft.element,C.address(row.address)+BigInt(i*et.size),path+'['+i+']',level+1,chain);}}
  }
 }
 walk(id,C.address(va),'',0,new Set());return {...initial,rows,clipped,complete:initial.complete&&!clipped,reason:clipped?'Some nested fields exceed supported records, depth, array or row limits.':initial.reason};
}
function declaration(p,id){
 const declarations=[],active=new Set(),done=new Map(),names=new Set(),warnings=[];let total=0;
 function emit(id){if(done.has(id))return done.get(id);const t=P.type(p,id);if(t.kind==='integer'&&[1,2,4,8].includes(t.size))return {name:t.name==='char'?'char':(t.signed?'int':'uint')+(t.size*8)+'_t',size:t.size,align:t.size};if(t.kind==='float'&&[4,8].includes(t.size))return {name:t.size===4?'float':'double',size:t.size,align:t.size};
  if(t.kind==='pointer'){const target=P.type(p,t.to);const primitive=['integer','float'].includes(target.kind)?emit(t.to).name:'void';if(primitive==='void')warnings.push('A non-scalar pointer target is represented as void; inspect its original PDB type separately.');return {name:primitive+' *',size:t.size,align:t.size};}
  if(!['struct','union'].includes(t.kind)||t.forward||!t.size||t.size>4096)throw Error('This layout cannot be expressed by the admitted C declaration subset.');if(active.has(id)||active.size>=8||declarations.length>=32)throw Error('Recursive or excessive C declarations.');
  if(!/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(t.name)||names.has(t.name))throw Error('C type name is invalid or ambiguous.');names.add(t.name);active.add(id);
  const members=P.members(p,t.fieldList);if(!members.complete||members.fields.length>64)throw Error('A complete field list of at most 64 members is required.');const lines=[],fieldNames=new Set();let extent=0,alignment=1,pad=0;
  for(const f of members.fields){if(!/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(f.name)||fieldNames.has(f.name)||f.name.startsWith('spectra_padding_'))throw Error('C field names are invalid or duplicated.');fieldNames.add(f.name);let ft=P.type(p,f.type),count=1,item;
   if(ft.kind==='array'){const et=P.type(p,ft.element);if(!et.size||!ft.size||ft.size%et.size||ft.size/et.size>256)throw Error('Unsupported array extent.');count=ft.size/et.size;item=emit(ft.element);}else item=emit(f.type);
   if(f.offset%item.align||f.offset+item.size*count>t.size||t.kind==='union'&&f.offset!==0||t.kind==='struct'&&f.offset<extent)throw Error('Packed or overlapping layout cannot be passed as a natural C layout.');
   if(t.kind==='struct'&&f.offset>extent)lines.push('  uint8_t spectra_padding_'+pad+++'['+(f.offset-extent)+'];');lines.push('  '+item.name+' '+f.name+(count!==1?'['+count+']':'')+';');extent=Math.max(extent,f.offset+item.size*count);alignment=Math.max(alignment,item.align);
  }
  if(t.size%alignment)throw Error('Packed trailing size cannot be represented by this C subset.');if(t.size>extent)lines.push('  uint8_t spectra_padding_'+pad+++'['+(t.kind==='union'?t.size:t.size-extent)+'];');
  const text='typedef '+t.kind+' '+t.name+' {\n'+lines.join('\n')+'\n} '+t.name+';';total+=text.length;if(total>16000)throw Error('C declaration budget exceeded.');declarations.push(text);active.delete(id);const out={name:t.name,size:t.size,align:alignment};done.set(id,out);return out;
 }
 const result=emit(id);return {name:result.name,text:declarations.join('\n\n'),warnings:[...new Set(warnings)],provenance:'Identity-matched PDB layout. Apply only with the matching architecture/ABI; the native engine must validate this declaration.'};
}
root.SpectraPdbDepth={expand,declaration};if(typeof module!=='undefined')module.exports=root.SpectraPdbDepth;
})(globalThis);
