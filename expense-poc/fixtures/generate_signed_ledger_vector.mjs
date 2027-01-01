// SPDX-License-Identifier: AGPL-3.0-or-later
// Independent Node canonical-byte/signature golden vector, public synthetic keys.
import {createHash,createPrivateKey,createPublicKey,sign} from 'node:crypto';
const hash=b=>createHash('sha256').update(b).digest();
const bytes=(s)=>Buffer.from(s,'utf8');
const u16=n=>{const b=Buffer.alloc(2);b.writeUInt16BE(n);return b;};
const i64=n=>{const b=Buffer.alloc(8);b.writeBigInt64BE(BigInt(n));return b;};
const string=s=>Buffer.concat([u16(bytes(s).length),bytes(s)]);
const makeKey=n=>{
 const priv=createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),Buffer.alloc(32,n)]),format:'der',type:'pkcs8'});
 const key=createPublicKey(priv).export({format:'der',type:'spki'}).subarray(-32);
 return {priv,key,id:hash(Buffer.concat([bytes('decentralized-expenses/member/v1\0'),key]))};
};
const keys=[1,2,3,4].map(makeKey);
const members=keys.map((k,i)=>({...k,role:[0,1,2,1][i]})).sort((a,b)=>a.id.compare(b.id));
const genesis=Buffer.concat([bytes('decentralized-expenses/genesis/v1\0'),Buffer.alloc(32,1),keys[0].id,u16(members.length),...members.flatMap(m=>[m.id,m.key,Buffer.from([m.role])])]);
const group=hash(genesis);
const allocation=(key,n)=>Buffer.concat([u16(1),string(key.id.toString('hex')),i64(n)]);
const event=Buffer.concat([bytes('decentralized-expenses/event/v1\0'),group,i64(0),keys[0].id,Buffer.alloc(32,7),Buffer.from([0]),u16(0),Buffer.from([1]),string('EUR'),i64(123),string('synthetic'),allocation(keys[0],123),allocation(keys[1],123)]);
const proposal=Buffer.concat([bytes('decentralized-expenses/event/v1\0'),group,i64(0),keys[1].id,Buffer.alloc(32,9),Buffer.from([4]),u16(0),Buffer.from([1]),string('EUR'),i64(123),string('synthetic payment'),allocation(keys[1],123),allocation(keys[0],123)]);
const confirmation=Buffer.concat([bytes('decentralized-expenses/event/v1\0'),group,i64(0),keys[0].id,Buffer.alloc(32,9),Buffer.from([5]),u16(1),hash(proposal),Buffer.from([0])]);
for(const [kind,body,signer] of [['genesis',genesis,keys[0]],['event',event,keys[0]],['settlement-proposal',proposal,keys[1]],['settlement-confirmation',confirmation,keys[0]]]){
 console.log([kind,hash(body).toString('hex'),sign(null,body,signer.priv).toString('hex'),body.toString('hex')].join('\t'));
}
