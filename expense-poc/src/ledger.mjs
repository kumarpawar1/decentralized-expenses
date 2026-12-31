// SPDX-License-Identifier: MIT OR Apache-2.0
// Experimental fixed-epoch protocol model, NOT production cryptography.
import { createHash, generateKeyPairSync, sign, verify, createPublicKey, randomBytes } from 'node:crypto';
import { minor,validateExpense } from './money.mjs';
export const MAX_EVENT=16384;
const hash=x=>createHash('sha256').update(x).digest('hex');
const isId=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
export function canonical(v,depth=0){
  if(depth>12)throw Error('depth');
  if(v===null||typeof v==='string'||typeof v==='boolean')return JSON.stringify(v);
  if(typeof v==='number'&&Number.isSafeInteger(v))return String(v);
  if(Array.isArray(v))return '['+v.map(x=>canonical(x,depth+1)).join(',')+']';
  if(v&&typeof v==='object'&&[Object.prototype,null].includes(Object.getPrototypeOf(v)))return '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canonical(v[k],depth+1)).join(',')+'}';
  throw Error('unsupported canonical value');
}
export function identity(){const {publicKey,privateKey}=generateKeyPairSync('ed25519');const pem=publicKey.export({type:'spki',format:'pem'});return {id:hash(pem),publicKey:pem,privateKey};}
function signed(body,key){const bytes=Buffer.from(canonical(body)); const signature=sign(null,bytes,key).toString('base64');return {id:hash(bytes),body,signature};}
function verifyEnvelope(e,pem,maxBytes=MAX_EVENT){
  if(!e||Object.keys(e).sort().join(',')!=='body,id,signature'||!isId(e.id)||typeof e.signature!=='string'||! /^[A-Za-z0-9+/]{86}==$/.test(e.signature))throw Error('invalid envelope');
  const bytes=Buffer.from(canonical(e.body));if(bytes.length>maxBytes||hash(bytes)!==e.id||!verify(null,bytes,createPublicKey(pem),Buffer.from(e.signature,'base64')))throw Error('invalid signature or hash');
}
export function genesis(owner,roster,nonce){
  const body={kind:'genesis',version:1,epoch:0,owner:owner.id,nonce,roster};
  return signed(body,owner.privateKey);
}
export function makeEvent(actor,g,kind,expense,parents,payload){
  return signed({version:1,group:g.id,epoch:0,author:actor.id,kind,expense,parents:[...parents].sort(),payload},actor.privateKey);
}
export class Ledger{
  constructor(g,pinned){
    const b=g.body;
    if(g.id!==pinned||b.kind!=='genesis'||b.version!==1||b.epoch!==0||!isId(b.owner)||typeof b.nonce!=='string'||!b.roster||!Object.hasOwn(b.roster,b.owner))throw Error('untrusted genesis');
    if(Object.keys(b.roster).length>100)throw Error('roster limit');
    for(const [id,r] of Object.entries(b.roster)){if(hash(r.key)!==id||!['admin','member','viewer'].includes(r.role)||createPublicKey(r.key).asymmetricKeyType!=='ed25519')throw Error('invalid roster');}
    if(b.roster[b.owner].role!=='admin')throw Error('owner role');
    verifyEnvelope(g,b.roster[b.owner].key,65536);this.g=structuredClone(g);this.events=new Map();this.pending=new Map();
  }
  ingest(e){
    // Clone to avoid accepting mutable aliases. Unknown parents are buffered after auth.
    e=structuredClone(e);const b=e.body;
    if(!b||Object.keys(b).sort().join(',')!=='author,epoch,expense,group,kind,parents,payload,version'||b.version!==1||b.group!==this.g.id||b.epoch!==0||!isId(b.expense)||!Array.isArray(b.parents)||b.parents.length>32||!b.parents.every(isId)||new Set(b.parents).size!==b.parents.length||b.parents.join(',')!==[...b.parents].sort().join(','))throw Error('invalid body');
    const r=this.g.body.roster[b.author];if(!r||r.role==='viewer')throw Error('not authorized');
    verifyEnvelope(e,r.key);
    if(this.events.has(e.id)||this.pending.has(e.id))return 'duplicate';
    if(!['create','edit','delete','resolve'].includes(b.kind))throw Error('invalid kind');
    if((b.kind==='create'&&b.parents.length!==0)||(['edit','delete'].includes(b.kind)&&b.parents.length!==1)||(b.kind==='resolve'&&b.parents.length<2))throw Error('invalid parents');
    if(b.kind==='delete'){if(b.payload!==null)throw Error('invalid deletion');}
    else if(b.kind==='resolve'&&b.payload===null){}else validateExpense(b.payload,this.g.body.roster);
    if(this.events.size+this.pending.size>=100000)throw Error('event limit');
    if(b.parents.some(id=>!this.events.has(id))){if(this.pending.size>=1000)throw Error('pending limit');this.pending.set(e.id,e);return 'pending';}
    this.accept(e);this.drain();return 'accepted';
  }
  accept(e){const b=e.body;
    if(b.kind==='create'){ /* Random 256-bit expense IDs; duplicate roots remain visible as conflicts. */ }
    else {
      const ps=b.parents.map(x=>this.events.get(x));
      if(ps.some(p=>!p||p.body.expense!==b.expense))throw Error('cross-expense parent');
      if(b.kind==='resolve'&&b.parents.some((a,i)=>b.parents.some((x,j)=>i!==j&&this.ancestors(x).has(a))))throw Error('resolution parents not concurrent');
    }
    this.events.set(e.id,e);
  }
  drain(){let progress=true;while(progress){progress=false;for(const [id,e] of this.pending){if(e.body.parents.every(p=>this.events.has(p))){this.pending.delete(id);try{this.accept(e);}catch{/* invalid buffered event excluded */}progress=true;}}}}
  ancestors(id){const seen=new Set(),stack=[id];while(stack.length){const v=stack.pop();if(seen.has(v))continue;seen.add(v);stack.push(...this.events.get(v).body.parents);}return seen;}
  projection(){
    const groups=new Map();for(const e of this.events.values()){const id=e.body.expense;if(!groups.has(id))groups.set(id,[]);groups.get(id).push(e);}
    const expenses=[],balances={};
    for(const [id,es] of [...groups].sort(([a],[b])=>a<b?-1:1)){
      const used=new Set(es.flatMap(e=>e.body.parents)),heads=es.filter(e=>!used.has(e.id)).map(e=>e.id).sort();
      let selected=heads.length===1?heads[0]:null;
      if(heads.length>1){
        const sets=heads.map(h=>this.ancestors(h));const common=[...sets[0]].filter(x=>sets.every(s=>s.has(x)));
        const maxima=common.filter(x=>!common.some(y=>x!==y&&this.ancestors(y).has(x)));
        if(maxima.length===1)selected=maxima[0];
      }
      const payload=selected?this.events.get(selected).body.payload:null;expenses.push({id,heads,selected,conflict:heads.length>1,payload});
      if(!payload)continue;
      const currency=payload.currency;balances[currency]??={};
      for(const [k,v] of Object.entries(payload.paid))balances[currency][k]=String(BigInt(balances[currency][k]??'0')+minor(v));
      for(const [k,v] of Object.entries(payload.shares))balances[currency][k]=String(BigInt(balances[currency][k]??'0')-minor(v));
    }
    return structuredClone({expenses,balances});
  }
  inventory(){return [...this.events.keys()].sort();}
  missing(known){const set=new Set(known);return this.inventory().filter(id=>!set.has(id)).map(id=>structuredClone(this.events.get(id)));}
}
export function expenseId(){return randomBytes(32).toString('hex');}
