// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import pkg from '@number0/iroh';
import {identity,genesis,makeEvent,expenseId,Ledger,canonical} from '../expense-poc/src/ledger.mjs';
import {allocate} from '../expense-poc/src/money.mjs';
import {seal,open} from '../expense-poc/src/transport.mjs';
const {Endpoint,EndpointAddr,RelayMode}=pkg;
const alpn=Array.from(Buffer.from('expense-poc/v1'));
async function endpoint(){const b=Endpoint.builder();b.applyMinimal();b.relayMode(RelayMode.disabled());b.bindAddr('127.0.0.1:0');b.alpns([alpn]);return await b.bind();}
const a=identity(),b=identity(),g=genesis(a,{[a.id]:{key:a.publicKey,role:'admin'},[b.id]:{key:b.publicKey,role:'member'}},randomBytes(16).toString('hex'));
const left=new Ledger(g,g.id),right=new Ledger(g,g.id),key=randomBytes(32);
const payload={amount:'1000',currency:'EUR',note:'synthetic',paid:{[a.id]:'1000'},shares:allocate('1000',{[a.id]:'1',[b.id]:'1'},'demo')};
left.ingest(makeEvent(a,g,'create',expenseId(),[],payload));
const ep1=await endpoint(),ep2=await endpoint();
try{
 const addr=ep1.boundSockets().find(x=>x.startsWith('127.0.0.1:'));
 assert.ok(addr,'explicit loopback socket');assert.equal(ep1.addr().relayUrl(),null);assert.equal(ep2.addr().relayUrl(),null);
 const target=new EndpointAddr(ep1.id(),null,[addr]);
 const receive=(async()=>{
   const incoming=await ep1.acceptNext();assert.ok(incoming);const conn=await (await incoming.accept()).connect();
   assert.ok(conn.remoteId().equals(ep2.id()));
   const stream=await conn.acceptBi(); const received=Buffer.from(await stream.recv.readToEnd(262172));
   for(const e of open(received,key,g.id))right.ingest(e);
   await stream.send.writeAll(Array.from(Buffer.from('accepted')));await stream.send.finish();
   return conn;
 })();
 const conn=await ep2.connect(target,alpn);
 assert.ok(conn.remoteId().equals(ep1.id()));
 const stream=await conn.openBi();
 await stream.send.writeAll(Array.from(seal(left.missing(right.inventory()),key,g.id)));await stream.send.finish();
 assert.equal(Buffer.from(await stream.recv.readToEnd(64)).toString(),'accepted');
 const peerConn=await receive;
 assert.equal(canonical(left.projection()),canonical(right.projection()));
 const paths=conn.paths();assert.ok(paths.some(p=>p.isSelected&&p.isIp&&!p.isRelay),'direct IP path selected');
 console.log('PASS: official Iroh N-API 1.2.0, minimal preset, relays disabled, direct IP QUIC selected, endpoint IDs authenticated, signed encrypted ledger replicated and converged.');
 console.log(JSON.stringify({path: 'direct IP',relay:false,accepted:right.inventory().length}));
 conn.close(0n,[]);peerConn.close(0n,[]);
}finally{await ep2.close();await ep1.close();}
