// SPDX-License-Identifier: AGPL-3.0-or-later
import { parseMoney } from '../src/money.mjs';
let cases = ['0','-0','1','-1','1.2','1.23','1.234','0.001','-0.00','00','1.','+1','-','1e3','1.2345','9223372036854775807','-9223372036854775808','92233720368547758.07','92233720368547758.08','-92233720368547758.07','9223372036854775.807','9223372036854775.808','１２',''];
let state=1729;
for(let i=0;i<256;i++){
 state=(Math.imul(state,1664525)+1013904223)>>>0;
 cases.push((state%2?'-':'')+String(state)+'.'+String(state%1000).padStart(3,'0'));
}
for(const c of ['EUR','USD','GBP','INR','CHF','JPY','KWD','XXX']){
 for(const s of cases){let expected;try{expected=parseMoney(s,c)}catch{expected='ERR'};console.log([c,s,expected].join('\t'));}
}
