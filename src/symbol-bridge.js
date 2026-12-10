/* Reviewed PDB names become ordinary, reversible analyst annotations. */
(function(root){
'use strict';
function prepare(rows,base,existing,provenance){
 if(!Array.isArray(rows)||rows.length>200||!Number.isSafeInteger(base)||base<0)throw Error('Symbol review requires up to 200 rows and an exact preferred base.');
 const addresses=new Map(),changes=[],skipped=[];
 for(const r of rows){const address=base+r.rva;if(!Number.isSafeInteger(r.rva)||r.rva<0||!Number.isSafeInteger(address)||typeof r.name!=='string'||!/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(r.name)){skipped.push({name:String(r.name).slice(0,128),reason:'Unsupported name or address'});continue;}if(!addresses.has(address))addresses.set(address,new Set());addresses.get(address).add(r.name);}
 const used=new Map();for(const [address,names]of addresses)for(const name of names){if(!used.has(name))used.set(name,new Set());used.get(name).add(address);}for(const [address,a]of existing)if(a.name){if(!used.has(a.name))used.set(a.name,new Set());used.get(a.name).add(address);}
 for(const [address,names]of addresses){const name=[...names][0],old=existing.get(address);if(names.size!==1||used.get(name).size!==1||old?.name){skipped.push({name,reason:'Ambiguous alias or existing analyst name'});continue;}const after={address,...old,name,comment:((old?.comment?old.comment+'\n':'')+provenance).slice(0,4000)};changes.push({address,before:old?structuredClone(old):null,after});}
 if(existing.size+changes.filter(c=>!existing.has(c.address)).length>10000)throw Error('Annotation limit: 10,000.');return {changes,skipped};
}
function apply(plan,annotations){for(const c of plan.changes)if(JSON.stringify(annotations.get(c.address)||null)!==JSON.stringify(c.before))throw Error('Annotations changed; prepare the symbol review again.');for(const c of plan.changes)annotations.set(c.address,structuredClone(c.after));}
function undo(plan,annotations){let removed=0,retained=0;for(const c of plan.changes){if(JSON.stringify(annotations.get(c.address))!==JSON.stringify(c.after)){retained++;continue;}if(c.before)annotations.set(c.address,structuredClone(c.before));else annotations.delete(c.address);removed++;}return {removed,retained};}
root.SpectraSymbolBridge={prepare,apply,undo};if(typeof module!=='undefined')module.exports=root.SpectraSymbolBridge;
})(globalThis);
