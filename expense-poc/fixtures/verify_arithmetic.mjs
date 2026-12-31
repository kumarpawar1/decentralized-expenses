import {readFileSync} from 'node:fs';
import {allocate} from '../src/money.mjs';
import assert from 'node:assert/strict';
const cases=JSON.parse(readFileSync(0,'utf8'));
for(const c of cases)assert.deepEqual(allocate(c.total,c.weights,c.seed),c.expected);
console.log(cases.length+' cross-language integer allocation vectors matched Python and Node.');
