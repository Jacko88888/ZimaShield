const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const src = fs.readFileSync('r5/ZimaShield/dashboard/static/zimashield/shield.js','utf8');
const replies = {
  '/health': {ok:true,clamav:'PONG'},
  '/api/engine': {online:true,version:'ClamAV test'},
  '/api/status': {active:null},
  '/api/history': {history:[]}
};
const app = {scanOK:x=>!!x,page:0,preview:false,busy:false,reading:false,allowed:()=>[],render:()=>{},
             json:async key=>replies[key]??null};
vm.createContext(app);
vm.runInContext(src.slice(src.indexOf('function result(s)'),src.indexOf('function render()'))+
                src.slice(src.indexOf('async function refresh()'),src.indexOf('async function start()')), app);
(async()=>{
  await app.refresh();
  assert.equal(app.state.ok,true);
  for(const key of ['/api/history','/api/status','/health','/api/engine']){
    const saved = replies[key];
    delete replies[key];
    await app.refresh();
    assert.equal(app.state.ok,false);
    const heading=app.result(app.state)[0];
    assert.match(heading,key==='/api/engine'?/unavailable/:/ClamAV online/);
    replies[key]=saved;
  }
  console.log('Dashboard separates scanner, protection, status and history failures');
})().catch(err=>{console.error(err);process.exitCode=1});
