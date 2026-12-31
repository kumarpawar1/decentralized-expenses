// SPDX-License-Identifier: AGPL-3.0-or-later
// Local-only test transport with a pre-shared experimental AES key.
// Not an MLS implementation, relay, or production network protocol.
import {randomBytes,createCipheriv,createDecipheriv} from 'node:crypto';
import {canonical} from './ledger.mjs';
import {createServer,createConnection} from 'node:net';
import {writeFile,rename,readFile} from 'node:fs/promises';
const MAX=256*1024;
const aad=(group)=>Buffer.from('expense-poc/v1:'+group);
export function seal(events,key,group){
  const plain=Buffer.from(canonical(events));if(plain.length>MAX)throw Error('batch limit');
  const nonce=randomBytes(12),c=createCipheriv('aes-256-gcm',key,nonce);c.setAAD(aad(group));
  return Buffer.concat([nonce,c.update(plain),c.final(),c.getAuthTag()]);
}
export function open(bytes,key,group){
  if(bytes.length<28||bytes.length>MAX+28)throw Error('frame limit');
  const d=createDecipheriv('aes-256-gcm',key,bytes.subarray(0,12));d.setAAD(aad(group));d.setAuthTag(bytes.subarray(-16));
  const result=JSON.parse(Buffer.concat([d.update(bytes.subarray(12,-16)),d.final()]).toString());
  if(!Array.isArray(result)||result.length>1000)throw Error('batch count');return result;
}
export async function exchangeLocal(packet,receive){
  // One-shot loopback connection; deliberately no WAN socket.
  const server=createServer(socket=>{let length=0; const chunks=[];socket.setTimeout(3000,()=>socket.destroy());
    socket.on('error',()=>{});
    socket.on('data',chunk=>{length+=chunk.length;if(length>MAX+28)socket.destroy();else chunks.push(chunk);});
    socket.on('end',()=>{try{receive(Buffer.concat(chunks));socket.end('ok');}catch{socket.end('reject');}});
  });
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  try{return await new Promise((resolve,reject)=>{const s=createConnection({host:'127.0.0.1',port:server.address().port},()=>s.end(packet));let response='';s.setTimeout(3000,()=>s.destroy(Error('timeout')));s.on('data',c=>response+=c);s.on('end',()=>resolve(response));s.on('error',reject);});}
  finally{await new Promise(r=>server.close(r));}
}
export async function saveSnapshot(path,events,key,group){const tmp=path+'.'+randomBytes(8).toString('hex')+'.tmp';await writeFile(tmp,seal(events,key,group),{mode:0o600,flag:'wx'});await rename(tmp,path);}
export async function restoreSnapshot(path,key,group){return open(await readFile(path),key,group);}
