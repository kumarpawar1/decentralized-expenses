import {identity,genesis,makeEvent,expenseId,Ledger,canonical} from '../src/ledger.mjs';
import {allocate} from '../src/money.mjs';
import {randomBytes} from 'node:crypto';
import assert from 'node:assert/strict';
import {performance} from 'node:perf_hooks';
const members=Array.from({length:100},identity), owner=members[0], roster=Object.fromEntries(members.map((x,i)=>[x.id,{key:x.publicKey,role:i===0?'admin':'member'}]));
const g=genesis(owner,roster,randomBytes(16).toString('hex')), a=new Ledger(g,g.id), b=new Ledger(g,g.id);
const t=performance.now();let bytes=0;
for(let i=0;i<1000;i++){
 const actor=members[i%100], amount=String(i*17+2),currency=i%3?'EUR':'JPY';
 const weights=Object.fromEntries(Array.from({length:5},(_,j)=>[members[(i+j)%100].id,'1']));
 const e=makeEvent(actor,g,'create',expenseId(),[],{amount,currency,note:'synthetic-'+i,paid:{[actor.id]:amount},shares:allocate(amount,weights,String(i))});
 a.ingest(e);bytes+=Buffer.byteLength(canonical(e));
}
const createMs=performance.now()-t;const r=performance.now();a.missing([]).reverse().forEach(e=>b.ingest(e));const replayMs=performance.now()-r;
const p=performance.now();assert.equal(canonical(a.projection()),canonical(b.projection()));for(const v of Object.values(b.projection().balances))assert.equal(Object.values(v).reduce((s,x)=>s+BigInt(x),0n),0n);
console.log(JSON.stringify({members:100,events:1000,replicas:2,converged:true,zeroSum:true,signedEnvelopeBytes:bytes,createAndAcceptMs:Math.round(createMs),replayMs:Math.round(replayMs),projectionComparisonMs:Math.round(performance.now()-p)},null,2));
