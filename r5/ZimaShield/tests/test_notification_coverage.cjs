const fs=require('fs'),vm=require('vm'),assert=require('node:assert/strict');
const js=fs.readFileSync(require('path').join(__dirname,'../dashboard/static/zimashield/shield.js'),'utf8');
const snippet=js.slice(js.indexOf('const policySkips='),js.indexOf('function result(s)'));
const ctx={preview:false,validNum:x=>Number.isSafeInteger(x)&&x>=0,count:x=>String(x),when:x=>String(x),title:x=>x.root_label,summary:()=>'',progress:()=>''};
vm.createContext(ctx);vm.runInContext(snippet+'\nthis.notices=notices',ctx);
const limit='Exceeds stream limit',e=(id,file,detail=limit,kind='skip')=>({id,ts:1,folder:'downloads',file,detail,kind});
const scan={id:20,root_label:'downloads / incoming',status:'clean',skipped:2,infected:0,errors:0,finished_at:'2026-01-01',skipped_details:[{file:'/scheduled-scan/downloads/ISO/one.iso',reason:limit},{file:'/scheduled-scan/downloads/ISO/two.iso',reason:limit}],skip_reason_counts:{[limit]:2}};
const state={ok:true,monitor:{warnings:[],events:[]},incidents:[e(1,'ISO/one.iso'),e(2,'ISO/two.iso'),e(3,'ISO/one.iso')],history:[scan]};
const warn=s=>ctx.notices(s).filter(r=>r[3]==='Warning');
let w=warn(state);assert.equal(w.length,1);assert.match(w[0][2],/one\.iso/);assert.match(w[0][2],/two\.iso/);
w=warn({...state,incidents:[...state.incidents,e(4,'another.iso')]});assert.equal(w.length,2);assert.ok(w.some(r=>r[2].includes('another.iso')));
w=warn({...state,incidents:[...state.incidents,e(4,'ISO/one.iso','Exceeds scanner inspection limit')]});assert.equal(w.length,2);
w=warn({...state,monitor:{...state.monitor,resolved:[{id:20,finished_at:scan.finished_at,infected:0,errors:0,skipped:2}]}});assert.equal(w.length,1);assert.ok(w[0][2].includes('one.iso'));
w=warn({...state,history:[{...scan,skipped_details:[]} ]});assert.equal(w.length,2); // missing matching evidence never hides coverage
assert.equal(ctx.notices({...state,incidents:[...state.incidents,e(4,'test','stream: Signature FOUND','detection')]}).filter(r=>r[3]==='Critical').length,1);
console.log('6 notification coverage assertions passed against exact dashboard source');
