// SPDX-License-Identifier: MIT OR Apache-2.0
// Independent reference model. No upstream source copied.
import { createHash } from 'node:crypto';
const LIMIT = 9223372036854775807n;
export const EXPONENT = Object.freeze({EUR:2,USD:2,GBP:2,INR:2,JPY:0,KWD:3,CHF:2});
export function minor(s) {
  if(typeof s!=='string'||! /^(0|-?[1-9][0-9]{0,18})$/.test(s)) throw Error('canonical minor-unit integer required');
  const n=BigInt(s); if(n>LIMIT||n< -LIMIT) throw Error('out of range'); return n;
}
export function parseMoney(s,currency){
  if(!Object.hasOwn(EXPONENT,currency)||typeof s!=='string'||! /^-?(0|[1-9][0-9]{0,18})(\.[0-9]{1,3})?$/.test(s)) throw Error('invalid money');
  const neg=s.startsWith('-'),[whole,frac='']=s.replace(/^-/,'').split('.'), e=EXPONENT[currency];
  if(frac.length>e) throw Error('excess precision');
  const n=BigInt(whole)*10n**BigInt(e)+BigInt(frac.padEnd(e,'0')||'0');return minor(String(neg?-n:n)).toString();
}
export function allocate(amount,weights,seed=''){
  const total=minor(amount), sign=total<0n?-1n:1n, mag=total*sign;
  if(!weights||typeof weights!=='object'||Array.isArray(weights))throw Error('weights required');
  const ids=Object.keys(weights).sort(), w=ids.map(id=>minor(weights[id]));
  if(!ids.length||ids.length>100||w.some(n=>n<0n))throw Error('invalid weights');
  const sum=w.reduce((a,b)=>a+b,0n);if(!sum)throw Error('zero weight');
  const rows=ids.map((id,i)=>({id,n:mag*w[i]/sum,r:mag*w[i]%sum,tie:createHash('sha256').update(JSON.stringify([seed,id])).digest('hex')}));
  rows.sort((a,b)=>a.r===b.r?(a.tie<b.tie?-1:a.tie>b.tie?1:a.id<b.id?-1:a.id>b.id?1:0):a.r>b.r?-1:1);
  let rem=mag-rows.reduce((s,x)=>s+x.n,0n);for(let i=0;rem>0n;i++,rem--)rows[i].n++;
  return Object.fromEntries(rows.sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0).map(x=>[x.id,String(x.n*sign)]));
}
export function validateExpense(p,roster){
  if(!p||Object.keys(p).sort().join(',')!=='amount,currency,note,paid,shares'||!Object.hasOwn(EXPONENT,p.currency)||typeof p.note!=='string'||p.note.length>256)throw Error('invalid expense');
  const total=minor(p.amount);
  for(const field of ['paid','shares']){
    const map=p[field];if(!map||typeof map!=='object'||Array.isArray(map))throw Error('invalid allocation');
    const ids=Object.keys(map);if(!ids.length||ids.length>100)throw Error('invalid allocation count');
    let sum=0n;for(const id of ids){if(!Object.hasOwn(roster,id))throw Error('unknown participant');const v=minor(map[id]); if((total>=0n&&v<0n)||(total<0n&&v>0n))throw Error('invalid sign');sum+=v;}
    if(sum!==total)throw Error('unbalanced '+field);
  }
}
export function split(amount,method,values,seed=''){
  const total=minor(amount);const ids=Object.keys(values).sort();
  if(!ids.length||ids.length>100)throw Error('participant count');
  if(method==='equal') return allocate(amount,Object.fromEntries(ids.map(id=>[id,'1'])),seed);
  if(method==='shares')return allocate(amount,values,seed);
  if(method==='percentage'){
    if(ids.reduce((s,id)=>s+minor(values[id]),0n)!==10000n)throw Error('percentages must total 10000 basis points');
    return allocate(amount,values,seed);
  }
  if(method==='exact'){
    if(ids.reduce((s,id)=>s+minor(values[id]),0n)!==total)throw Error('exact split mismatch');
    if(ids.some(id=>total<0n?minor(values[id])>0n:minor(values[id])<0n))throw Error('invalid sign');
    return Object.fromEntries(ids.map(id=>[id,values[id]]));
  }
  if(method==='adjustment'){
    const offsets=Object.fromEntries(ids.map(id=>[id,minor(values[id])]));
    const remainder=total-Object.values(offsets).reduce((a,b)=>a+b,0n);
    const base=allocate(minor(String(remainder)).toString(),Object.fromEntries(ids.map(id=>[id,'1'])),seed);
    const out=Object.fromEntries(ids.map(id=>[id,minor(String(minor(base[id])+offsets[id])).toString()]));
    return split(amount,'exact',out,seed);
  }
  throw Error('unknown split method');
}
export function settlementPlan(balances){
  const values=Object.entries(balances).map(([id,v])=>({id,n:minor(v)}));
  if(values.reduce((s,x)=>s+x.n,0n)!==0n)throw Error('unbalanced group');
  const cmp=(a,b)=>a.n===b.n?(a.id<b.id?-1:a.id>b.id?1:0):a.n>b.n?-1:1;
  const creditors=values.filter(x=>x.n>0n).sort(cmp);
  const debtors=values.filter(x=>x.n<0n).map(x=>({...x,n:-x.n})).sort(cmp);
  const out=[];let d=0,c=0;while(d<debtors.length&&c<creditors.length){const a=debtors[d],b=creditors[c],n=a.n<b.n?a.n:b.n;out.push({from:a.id,to:b.id,amount:String(n)});a.n-=n;b.n-=n;if(a.n===0n)d++;if(b.n===0n)c++;}
  return out;
}
