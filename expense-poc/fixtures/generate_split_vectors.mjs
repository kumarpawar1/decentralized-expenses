// SPDX-License-Identifier: AGPL-3.0-or-later
import { split } from '../src/money.mjs';
let state=9191;
const random=()=>state=(Math.imul(state,1664525)+1013904223)>>>0;
const serialize=map=>Object.entries(map).sort(([a],[b])=>a<b?-1:a>b?1:0).map(([id,v])=>id+':'+v).join(',');
function vector(amount,method,values,seed){
 let expected;try{expected=serialize(split(String(amount),method,values,seed))}catch{expected='ERR'}
 console.log([method,String(amount),seed,serialize(values),expected].join('\t'));
}
for(let i=0;i<200;i++){
 const n=2+random()%15, ids=Array.from({length:n},(_,j)=>'p'+String(j).padStart(2,'0'));
 const amount=BigInt(random()%1000000+1)*(i%2?-1n:1n), seed='case-'+i;
 const values=Object.fromEntries(ids.map(id=>[id,String(random()%100)]));
 vector(amount,'equal',values,seed);
 vector(amount,'shares',values,seed);
 const pct=Object.fromEntries(ids.map(id=>[id,'0']));
 let left=10000;
 for(const id of ids.slice(0,-1)){const v=random()%(left+1);pct[id]=String(v);left-=v;}
 pct[ids.at(-1)]=String(left);
 vector(amount,'percentage',pct,seed);
 vector(amount,'exact',split(String(amount),'equal',values,seed),seed);
 const offsets=Object.fromEntries(ids.map(id=>[id,String((random()%100)-50)]));
 vector(amount,'adjustment',offsets,seed);
}
const max=9223372036854775807n;
for(const amount of [0n,1n,-1n,max,-max]){
 for(const method of ['equal','shares','percentage','exact','adjustment']){
  vector(amount,method,{a:'0',b:'0'},'edge');
  vector(amount,method,{a:String(max),b:String(max)},'edge');
 }
}
vector(11n,'percentage',{a:'9999',b:'0'},'bad');
vector(11n,'percentage',{a:'10001',b:'-1'},'bad');
vector(11n,'exact',{a:'12',b:'-1'},'bad');
vector(11n,'shares',{a:'-1',b:'2'},'bad');
vector(11n,'adjustment',{a:'-100',b:'0'},'bad');
