import {test} from 'node:test';
import assert from 'node:assert/strict';
import {collectFiles,MAX_SELECTION} from '../src/intake.mjs';
import {LIMITS,scanRepository} from '../src/engine.mjs';
const utf=s=>new TextEncoder().encode(s); 
function file(name,text,root='',extras={}){const data=utf(text);return {name,webkitRelativePath:root,size:data.length,arrayBuffer:async()=>data.buffer,...extras};}
test('folder import discards only the grant root; loose files use basename',async()=>{
 const input=[file('app.js','let local=true;','FictionalCustomer/src/app.js')];
 const [folder]=await collectFiles(input,{directory:true}),[single]=await collectFiles(input);assert.equal(folder.path,'src/app.js');assert.equal(single.path,'app.js');
});
test('excluded trees, binary extensions, oversized files and invalid paths are never read',async()=>{
 let reads=0;const trap={arrayBuffer:()=>{reads++;throw Error('must not read')}};
 const files=[file('file.js','x','root/node_modules/pkg/file.js',trap),file('photo.png','x','root/photo.png',trap),file('big.js','x','root/big.js',{...trap,size:LIMITS.maxFileBytes+1}),file('x.js','x','root/../x.js',trap)];
 const rows=await collectFiles(files,{directory:true});assert.equal(reads,0);assert.equal(rows.length,4);assert(rows.every(r=>r.skipReason&&!('text'in r)));
});
test('unreadable, binary-looking and invalid UTF-8 data receive metadata only',async()=>{
 const rows=await collectFiles([file('bad.js','x','',{arrayBuffer:async()=>{throw Error('fixture')}}),file('nul.js','n\0l'),file('utf.js','xx','',{arrayBuffer:async()=>Uint8Array.of(255,255).buffer})]);assert.deepEqual(rows.map(r=>r.skipReason),['unreadable','binary','invalid-text']);
});
test('duplicate basenames do not read second file in separate files mode',async()=>{
 const rows=await collectFiles([file('a.js','one'),file('a.js','two','',{arrayBuffer:async()=>{throw Error('duplicate read')}})]);assert.equal(rows[1].skipReason,'duplicate');
});
test('raw selection count guarded before reads; pending scans can be superseded',async()=>{
 await assert.rejects(collectFiles({length:MAX_SELECTION+1}),/selection-limit/);
 const outcome=await collectFiles([file('a.js','abc')],{active:()=>false});assert.equal(outcome,null);
});
test('unknown content does not propagate to results after intake',async()=>{
 const raw='mZ5'+'hRp8tPx4vFq8W';const payload='const api_key = "'+raw+'";';
 const report=scanRepository(await collectFiles([file('check.js',payload)]));assert.equal(report.summary.filesScanned,1);assert(!JSON.stringify(report).includes(raw));assert(!JSON.stringify(report).includes(payload));
});
