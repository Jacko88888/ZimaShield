const preview=false;

const names=['Dashboard','Protection','Docker access','Schedule','Notifications','Settings'];
const paths=['M4 4h16v16H4zM4 10h16M11 10v10','M12 2l9 4v6q0 6-9 10-9-4-9-10V6z M8 12l3 3 5-6','M3 7l9-5 9 5v10l-9 5-9-5zM3 7l9 5 9-5M12 12v10','M3 5h18v16H3zM7 3v5M17 3v5M3 11h18M7 15h3M14 15h3','M4 17h16l-2-4V9a6 6 0 0 0-12 0v4zM10 20q2 3 4 0M12 2v1','M3 6h6m4 0h8M3 18h10m4 0h4M11 4v4M15 16v4M3 12h2m4 0h12M7 10v4','M12 5a8 8 0 1 1-.01 0M10 2h4M18 6l2-2M12 13l4-4','M3 6h7l2 2h9v12H3zM3 10h18','M4 12a8 8 0 1 0 2-5L3 10M3 5v5h5M12 8v5l3 2','M12 3l10 18H2zM12 10v4m0 3v.2'];
const icon=(i,n=23,c='currentColor')=>'<svg aria-hidden="true" width="'+n+'" height="'+n+'" viewBox="0 0 24 24" stroke="'+c+'" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round" fill="none"><path d="'+paths[i]+'"/></svg>';
const nav=document.querySelector('nav'),main=document.querySelector('main');
nav.innerHTML=names.map((n,i)=>'<button title="'+n+'" aria-label="'+n+'" data-nav="'+i+'">'+icon(i)+n+'</button>').join('');
document.querySelector('#tile').onclick=()=>show(4,1);

nav.addEventListener('click',e=>{const b=e.target.closest('button');if(b)show(+b.dataset.nav)});
const $=q=>document.querySelector(q),esc=v=>String(v??'').replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';');
const stamp=$('#stamp'),tile=$('#tile'),badge=$('#tile b');
const when=t=>t&&Number.isFinite(Date.parse(t))?new Date(t).toLocaleString('en-AU',{day:'numeric',month:'short',year:'numeric',hour:'numeric',minute:'2-digit',timeZone:Intl.DateTimeFormat().resolvedOptions().timeZone}):'Time unavailable';
const count=n=>Number.isSafeInteger(n)&&n>=0?n.toLocaleString('en-AU'):'—';
const go=(i,text)=>'<button data-go="'+i+'">'+esc(text)+'</button>';
const row=(a,b,c='')=>'<div class="row"><div><b>'+esc(a)+'</b><p>'+esc(b)+'</p></div><small>'+esc(c)+'</small></div>';
let schedules=[];const scheduleNames={downloads:'Downloads folder',incoming:'Incoming folder',construction:'Nightly folder 1',documents:'Nightly folder 2',gallery:'Weekly folder 1',media:'Weekly folder 2',photos:'Weekly folder 3',additional_photos:'Weekly folder 4'};let selectedFolderNames={};
const folderName=v=>typeof v==='string'&&v.startsWith('Approved folders/')?(selectedFolderNames[v.split('/')[1]]||scheduleNames[v.split('/')[1]]||v):v;
let page=0,filter=0,selected='',busy=false,reading=false,feedback='',large=false;
let dock=preview?demoDocker:null;
let state=preview?example:{ok:false,reason:'Connecting to ClamAV…'};
const validNum=x=>Number.isSafeInteger(x)&&x>=0;
function scanOK(x){return x&&typeof x.status==='string'&&['files_scanned','infected','skipped','errors'].every(k=>validNum(x[k]))}
function allowed(storage){
 if(!Array.isArray(storage?.approved)||!Array.isArray(storage.disks))return [];
 return storage.disks.flatMap(d=>d.folders||[]).filter(x=>typeof x.path==='string'&&x.path.includes('/')&&x.path!=='__all__'&&x.whole_disk===false&&x.approved===true&&x.excluded===false&&storage.approved.includes(x.path)&&!x.path.split('/').some(s=>['','.','..'].includes(s))).map(x=>x.path)
}
async function api(path,options={}){
 const r=await fetch(path,{mode:'same-origin',credentials:'same-origin',redirect:'error',cache:'no-store',signal:AbortSignal.timeout(7000),...options});
 if(r.status===401){location.replace('/account/login');throw Error('Session expired');}
 if(!r.ok)throw Error(r.status===409?'Scanner busy or folder unavailable.':'Dashboard returned HTTP '+r.status+'.');
 return r
}
const json=async path=>(await api(path)).json();
function title(x){return x?.folders?.length?x.folders.join(' · '):x?.root_label||'Scan'}
function summary(x){return count(x.files_scanned)+' scanned · '+count(x.skipped)+' skipped · '+count(x.errors)+' errors · '+count(x.infected)+' detections'}
function issues(x){return Boolean(x.infected||x.errors||x.skipped)}
function progress(x){
 const scanned=Number.isSafeInteger(x.files_total)&&x.files_total>0?count(x.files_scanned)+' of '+count(x.files_total)+' scanned':count(x.files_scanned)+' scanned';
 return scanned+' · '+count(x.infected)+' detections · '+count(x.skipped)+' skipped · '+count(x.errors)+' errors'
}
function detailRows(x){
 let html=x.skipped?'<p>'+esc(skipInfo(x).text)+'</p>':'';
 if(x.infected)html+='<p>Detection records show what the scanner saw. A file may have since been removed.</p>';
 for(const [key,num,label] of [['detections',x.infected,'detections'],['error_details',x.errors,'errors'],['skipped_details',x.skipped,'skipped entries']]){
   const list=Array.isArray(x[key])?x[key]:[];
   if(num>list.length)html+='<p>Details available for '+count(list.length)+' of '+count(num)+' '+label+'.</p>';
   const entries=list.map(d=>row(d.file,d.reason||d.error||d.signature)).join('');
   html+=key==='skipped_details'&&entries?'<details><summary>Skipped file details</summary>'+entries+'</details>':entries
 }
 return html
}
const policySkips=new Set(['Excluded by safety policy','Excluded by policy',
 'Excluded system or application-data name','Excluded system, database, quarantine or partial file',
 'Partial download','SQLite database']);
const limitReason='Exceeds stream limit';
function skipInfo(x){
 const total=validNum(x.skipped)?x.skipped:0;
 const sampled=new Map();
 const list=Array.isArray(x.skipped_details)?x.skipped_details:[];
 for(const detail of list.slice(0,total)){
  const reason=typeof detail?.reason==='string'&&detail.reason?detail.reason:'Reason unavailable';
  sampled.set(reason,(sampled.get(reason)||0)+1);
 }
 let groups=sampled,missing=Math.max(0,total-list.length);
 const aggregate=x.skip_reason_counts;
 if(aggregate&&typeof aggregate==='object'&&!Array.isArray(aggregate)){
  const all=new Map(Object.entries(aggregate));
  if([...all].every(([k,n])=>k&&validNum(n)&&n>0&&n<=total)&&
     [...all.values()].reduce((a,b)=>a+b,0)===total&&
     [...sampled].every(([k,n])=>(all.get(k)||0)>=n)){
   groups=all;missing=0;
  }
 }
 let unknown=missing,limited=0;
 for(const [reason,n] of groups){
  if(reason===limitReason||reason==='Exceeds scanner inspection limit')limited+=n;
  else if(!policySkips.has(reason))unknown+=n;
 }
 return {unknown,limited,text:[...Array.from(groups,([k,n])=>count(n)+' × '+k),
  ...(missing?[count(missing)+' without retained reasons']:[])].join(' · ')};
}
// Deduplicate only exact folder-relative paths with the same limit reason.
function matchedLimitWarnings(s){
 const scopes=new Set(),matched=new Map(),seen=new Set();
 const limit=r=>r===limitReason||r==='Exceeds scanner inspection limit';
 const incidentMap=new Map();
 for(const e of s.incidents||[]){
  if(e.resolved||e.kind!=='skip'||!limit(e.detail))continue;
  const key=JSON.stringify([e.folder,e.file,e.detail]);
  if(!incidentMap.has(key))incidentMap.set(key,e);
 }
 for(const x of [s.active,...(s.history||[])].filter(Boolean)){
  const reviewed=x!==s.active&&s.monitor?.resolved?.some(r=>r.id===x.id&&r.finished_at&&r.finished_at===x.finished_at&&r.infected===x.infected&&r.errors===x.errors&&r.skipped===x.skipped);
  if(reviewed)continue;
  const scope=title(x),sk=skipInfo(x);
  if(!(sk.unknown||sk.limited)||scopes.has(scope))continue;
  scopes.add(scope);
  const matches=[];
  for(const d of Array.isArray(x.skipped_details)?x.skipped_details:[]){
   if(!limit(d.reason)||typeof d.file!=='string')continue;
   const m=/^\/scheduled-scan\/(downloads|incoming)\/(.+)$/.exec(d.file);
   if(!m||m[2].split('/').some(p=>!p||p==='.'||p==='..'))continue;
   const key=JSON.stringify([m[1],m[2],d.reason]);
   if(incidentMap.has(key)&&!seen.has(key)){seen.add(key);matches.push(incidentMap.get(key));}
  }
  if(matches.length)matched.set(x,matches);
 }
 return {matched,seen};
}
function notices(s){
 const rows=[],seen=new Set(),seenSkips=new Set(),limits=matchedLimitWarnings(s),unmatchedLimits=new Map();
 const add=(level,label,detail)=>rows.push([level==='Critical'||level==='Warning'?1:0,label,detail,level]);
 if(!s.ok)add('Warning',s.engineOnline?'Protection needs attention':'ClamAV status unavailable',s.reason);
 if(preview)add('Warning','Docker storage access','Earlier checks found writable paths to Docker storage.');
 const m=s.monitor;
 if(s.ok&&!preview&&!m)add('Warning','Security monitor unavailable','No fresh host report. Check the collector.');
 if(s.ok&&!preview&&s.incidents===null)add('Warning','Incoming event log unavailable','Check the event journal.');
 for(const e of s.incidents||[]){
  if(!e.resolved&&e.kind==='skip'){
   const key=JSON.stringify([e.folder,e.file,e.detail]);
   if(seenSkips.has(key))continue;seenSkips.add(key);
   if(e.detail===limitReason||e.detail==='Exceeds scanner inspection limit'){
    if(!limits.seen.has(key)){
     if(!unmatchedLimits.has(e.folder))unmatchedLimits.set(e.folder,[]);
     unmatchedLimits.get(e.folder).push(e);
    }
    continue;
   }
  }
 const level=e.resolved?'Resolved':e.kind==='detection'?'Critical':'Warning';
 add(level,'Incoming · '+e.folder+' · #'+e.id,when(new Date(e.ts*1000).toISOString())+' · '+e.file+' · '+e.detail)
 }
 for(const [folder,events] of unmatchedLimits){
  add('Warning','Coverage · '+folder+' incoming limits',events.map(e=>e.file+' · '+e.detail).join(' · ')+' · Open scan history for individual runs.');
 }
 if(m){
  for(const msg of m.warnings){
 if(msg==='Detection recorded. Review scan details.'&&s.incidents?.some(e=>!e.resolved&&e.kind==='detection'))continue;
 add(msg==='Detection recorded. Review scan details.'?'Critical':'Warning','Host monitoring',msg);
 }
  for(const pair of m.events)add('Information','Host event · '+when(new Date(pair[0]*1000).toISOString()),pair[1]);
 }
 for(const x of [s.active,...(s.history||[])].filter(Boolean)){
  const active=x===s.active, key=title(x), label=(active?'Active scan':'History')+' · '+key;
  const text=active?progress(x):when(x.finished_at||x.started_at)+' · '+x.status+' · '+summary(x);
  const review=!active&&m?.resolved?.some(r=>r.id===x.id&&r.finished_at&&r.finished_at===x.finished_at&&r.infected===x.infected&&r.errors===x.errors&&r.skipped===x.skipped);
  if(review){add('Resolved',label,text+' · Verified review on record');continue}
  if(x.infected)add('Critical',label,text+' · Detection recorded. Verify the current file status.');
  else if(x.errors||(!active&&x.status!=='clean'))add('Warning',label,text);
  else add('Information',label,text);
  const sk=skipInfo(x);
  if((sk.unknown||sk.limited)&&!seen.has(key)){
   seen.add(key);
   const why=[sk.limited?count(sk.limited)+' over scan limits':'',sk.unknown?count(sk.unknown)+' other or unexplained skips':''].filter(Boolean).join(' · ');
   const confirmed=limits.matched.get(x)||[];
   const files=confirmed.length?' · Also reported by incoming watcher: '+confirmed.map(e=>e.file+' ('+e.detail+')').join(' · '):'';
   add('Warning','Coverage · '+key,why+'. '+sk.text+files+' · One warning per folder scope. Open scan history for individual runs.');
  }
 }
 return rows.sort((a,b)=>['Critical','Warning','Information','Resolved'].indexOf(a[3])-['Critical','Warning','Information','Resolved'].indexOf(b[3]))
}
function result(s){
 const x=s.history?.[0];
 if(!s.ok)return s.engineOnline?['ClamAV online · Check protection',s.reason,'warn']:['Scanner status unavailable',s.reason,'neutral'];
 if(s.active)return [s.active.infected?'Detections during scan':'Scan in progress',title(s.active)+' · '+progress(s.active),issues(s.active)?'warn':''];
 if(!x)return ['Scanner online','No completed scan available.',''];
 if(x.infected)return ['Detections recorded',summary(x),'warn'];
 if(x.status!=='clean'||x.errors)return ['Check the last scan',summary(x),'warn'];
 return ['Last scan found no threats',summary(x),x.skipped?'warn':'']
}
function render(){
 const s=state,records=notices(s),n=records.filter(x=>x[0]).length,x=s.history?.[0],a=s.active;
 const [heading,sub,tone]=result(s);
 stamp.textContent=preview?'Offline preview':s.ok||s.engineOnline?'ClamAV · '+when(s.time):'Status unavailable';
 badge.textContent=n||'0';tile.dataset.tone=!s.ok?'neutral':n?'warn':'ok';
 document.body.classList.toggle('docker',page===2&&!!dock);
 Array.from(nav.children).forEach((b,j)=>b.setAttribute('aria-current',j===page));
 let h='<h1>'+esc(names[page]||['Scan history','Scan folders','Quarantine'][page-6])+'</h1>';
 if(page===0){
 h='<div class="hero"><div>'+icon(1,62)+'<div><h1>'+esc(heading)+'</h1><p>'+esc(sub)+'</p></div></div><div class="status '+tone+'">'+(preview?'Saved report':s.ok?'Scanner online':s.engineOnline?'Review required':'Check connection')+'</div></div>';
 h+='<div class="line">'+icon(n?9:1,34)+'<div><h2>'+(n?n+' review item'+(n===1?'':'s'):'No issues flagged in available records')+'</h2><p>'+esc(n?records.find(r=>r[0])[1]+' · See details in Notifications.':x?title(x)+' · '+when(x.finished_at||x.started_at):'Check the scanner and schedule.')+'</p></div>'+go(4,n?'Review items →':'View activity →')+'</div><div class="grid">'+[
 [6,'Scan folders',a?'View progress':preview?'View saved scope':s.folders?.length?s.folders.length+' approved':'Check approvals',7,'#75b0ff'],
 [7,'Scan schedule','browser local time',3,'#ffcb79'],[2,'Docker access',dock?dock.items.length+' saved containers':s.monitor?.dockerOK?count(s.monitor.docker.length)+' running':'Open a saved report',2,'#9cafff'],
 [1,'Protection','Scanner & quarantine',1,'#65e8c6'],[8,'Scan history',x?when(x.finished_at||x.started_at):'View results',6,'#86cfff'],[4,'Notifications',n+' for review',4,'#c9a5ff']].map(([k,t,d,j,c])=>'<button class="card" data-go="'+j+'">'+icon(k,48,c)+'<strong>'+t+'</strong><small>'+esc(d)+'</small></button>').join('')+'</div>';
 }
 if(page===1)h+=row('ClamAV engine',s.engine||s.reason||'Version unavailable',preview?'Saved report':s.ok||s.engineOnline?'Online':'Unavailable')+row('Scheduled scanning','Selected installer-approved folders. Check history to confirm completed runs.','Reported schedule')+row('Real-time scanning','Event alerts and scheduled scans do not block file access.','Unverified')+row('Quarantine','Review existing records. No automatic moves, restores or deletions from ZimaShield.',s.quarantine?count(s.quarantine.length)+' records':'Unavailable')+'<div class="tabs">'+go(7,'Scan folders')+go(8,'Review quarantine')+'</div>';
 if(page===1&&s.monitor)h+=s.monitor.checks.map(r=>row(...r)).join('');
 if(page===2){
 if(s.monitor?.dockerOK&&!dock)h+='<p>Running containers · '+esc(when(new Date(s.monitor.ts*1000).toISOString()))+' · Configuration review</p>'+s.monitor.docker.map(d=>row(d.name,[d.condition,...d.flags].join(' · '),d.priority)).join('');
 
 if(dock){if(!$('#inventoryFrame')){main.innerHTML='<iframe id="inventoryFrame" sandbox="allow-scripts" title="Docker access"></iframe>';const fr=$('#inventoryFrame');fr.removeAttribute('sandbox');fr.onload=()=>fr.contentWindow.postMessage({type:'report',payload:encodeState(dock)},location.origin);fr.src='review.html'}return}
 h+='<div class="box"><h2>Open your saved Docker review</h2><p>Select the ZimaShield 0.4.1 HTML report. It stays in this browser. A saved report is separate from the live list.</p><input id="report" type="file" accept=".html"><p id="reportError"></p></div>'
 }
 if(page===3)h+='<p>Configured local schedule · check history for actual runs.</p>'+schedules.map(v=>row(...v)).join('')+'<div class="tabs">'+go(6,'View scan history')+'</div>';
 if(page===4)h+='<p>Recent records only. Critical means a detection needs review. Repeated skips are grouped by folder. Resolved requires a verified review.</p>';
 if(page===4&&a&&issues(a)&&filter!==2)h+='<div class="tabs">'+go(7,'View active findings')+'</div>';
 if(page===4)h+='<div class="tabs">'+['All','Review','Information','Critical','Warning','Resolved'].map((t,i)=>'<button data-filter="'+i+'" aria-pressed="'+(filter===i)+'">'+t+'</button>').join('')+'</div>'+(records.filter(r=>!filter||(filter===1?r[0]:r[3]===['','','Information','Critical','Warning','Resolved'][filter])).map(r=>'<section class="'+r[3]+'">'+row(r[1],r[2],r[3])+'</section>').join('')||'<p>No matching records.</p>')+'<div class="tabs">'+go(6,'See file details')+'</div>';
 if(page===5)h+='<div class="tabs"><button id="large" aria-pressed="'+large+'">Larger text</button>'+(!preview?'<button id="refresh">Refresh now</button>':'')+'</div>'+'<div class="box"><h2>Account &amp; Security</h2><p>Change username, password, recovery and scan schedules.</p><a class="account-link" href="/account/security">Manage account &amp; security →</a></div>'+row('ZimaShield 0.7.0 review','Dashboard for ZimaOS',preview?'Offline preview':'ClamAV integration')+row('Time zone',Intl.DateTimeFormat().resolvedOptions().timeZone)+row('Docker access','Report data stays in this browser.',dock?'Saved inventory':s.monitor?.dockerOK?'Live':'Disconnected')+(dock&&!preview?'<div class="tabs"><button id="clear">Close Docker report</button></div>':'');
 if(page===6)h+='<p>Most recent dashboard records · browser local time</p>'+((s.history||[]).map(v=>'<details><summary>'+esc(title(v))+' · '+esc(when(v.finished_at||v.started_at))+' · '+esc(v.status)+'</summary><p>'+esc(summary(v))+'</p>'+detailRows(v)+'</details>').join('')||'<p>No scan history available.</p>');
 if(page===7){
 h+=a?row(title(a),progress(a),a.phase)+detailRows(a):'';
 h+=preview?'<p>Saved schedule · Manual scanning is disabled in this offline preview.</p>'+schedules.map(v=>row(...v)).join(''):'<p>Only approved individual folders are listed. Scans report findings without moving files.</p>';
 if(!preview&&s.ok&&!a&&s.folders?.length){
 const folders=s.folders;
 if(!folders.includes(selected))selected='';
 h+='<div class="box"><label>Approved folder <select id="folder"><option value="">Choose a folder</option>'+folders.map((v,j)=>'<option value="'+j+'" '+(selected===v?'selected':'')+'>'+esc(folderName(v))+'</option>').join('')+'</select></label><div class="tabs"><button id="scan" '+(busy||!selected?'disabled':'')+'>Start scan</button></div></div>'
 }else if(!preview&&!a)h+='<p>Manual scanning unavailable. Check the engine and existing folder approvals.</p>';
 h+='<p role="status">'+esc(feedback)+'</p><div class="tabs">'+go(6,'Scan history')+'</div>'
 }
 if(page===8)h+='<p>Read-only records</p>'+(s.quarantine?.map(q=>row(q.original_path,q.signature,q.status)).join('')||(s.quarantine?'No quarantine records.':'Records unavailable.'));
 main.innerHTML=h+'<footer><span>'+(preview?'Offline example · synthetic data · No Cube connection':s.ok||s.engineOnline?'ClamAV checked '+esc(when(s.time))+' · browser local time':'ClamAV unavailable')+'</span><span>Badge counts issues in available records</span></footer>';
}
function show(i,f=0){page=i;filter=f;render()}
function encodeState(o){const bytes=new TextEncoder().encode(JSON.stringify(o));let str='';for(let j=0;j<bytes.length;j+=4096)str+=String.fromCharCode(...bytes.slice(j,j+4096));return btoa(str)}
async function refresh(){
 if(preview||busy||reading)return;
 reading=true;
 try{
 const config=await json('/api/account/protection').catch(()=>null);if(config?.policy){selectedFolderNames=Object.fromEntries(Object.entries(config.folder_labels||{}).filter(([k,v])=>Object.prototype.hasOwnProperty.call(scheduleNames,k)&&typeof v==='string'&&v.length<=150));const p=config.policy,labels=group=>group.filter(x=>p.folders.includes(x)).map(x=>selectedFolderNames[x]||scheduleNames[x]).join(' · ');schedules=[['Every '+p.fast_minutes+' minutes',labels(['downloads','incoming'])],['Nightly at '+p.night_time,labels(['construction','documents'])],[[ 'Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday'][p.weekly_day]+' at '+p.weekly_time,labels(['gallery','media','photos','additional_photos'])]].filter(x=>x[1]);}
 const [health,engine,status,hist,storage,quar]=await Promise.all(['/health','/api/engine','/api/status','/api/history','/api/storage','/api/quarantine'].map(path=>json(path).catch(()=>null)));
 const engineOnline=engine?.online===true;
 let reason='';
 if(!engineOnline)reason='The dashboard could not reach ClamAV. Check scanner startup and the shared scanner network.';
 else if(health?.ok!==true||health.clamav!=='PONG')reason='Protection checks failed. Check folder mounts and the incoming worker before scanning.';
 else if(!status||typeof status!=='object'||!('active' in status)||status.active&&!scanOK(status.active))reason='Scan status is unavailable. Check dashboard logs.';
 else if(!Array.isArray(hist?.history)||!hist.history.every(scanOK))reason='Scan history could not be verified. Check dashboard storage.';

 let monitor=null,incidents=null;
 try{const ev=await json('/api/shield/events');if(Array.isArray(ev.events)&&ev.events.every(x=>x&&Number.isSafeInteger(x.id)&&typeof x.file==='string'&&Number.isFinite(x.ts)&&Math.abs(x.ts)<1e11))incidents=ev.events}catch{}
 
 try{
 const v=await json('/shield-state.json');
 if(v.schema===1&&Number.isFinite(v.ts)&&Math.abs(Date.now()/1000-v.ts)<150&&['warnings','events','docker','checks','resolved'].every(k=>Array.isArray(v[k]))&&v.events.every(e=>Array.isArray(e)&&Number.isFinite(e[0])&&e[0]>=0&&e[0]<1e11)&&v.docker.every(d=>d&&Array.isArray(d.flags))&&v.checks.every(Array.isArray)&&v.resolved.every(r=>r&&Number.isSafeInteger(r.id)))monitor=v;
 }catch{}
 const folders=allowed(storage);
 state={ok:!reason,reason,engineOnline,monitor,incidents,engine:engineOnline?engine.version:null,time:new Date().toISOString(),active:scanOK(status?.active)?status.active:null,history:(Array.isArray(hist?.history)?hist.history.filter(scanOK):[]).filter(r=>r.status!=='running'),folders,quarantine:Array.isArray(quar?.items)?quar.items:null};
 }catch{state={ok:false,reason:'Could not verify ClamAV and scan history. Check the dashboard connection.'}}
 finally{reading=false}
 if((page!==2||!dock)&&!(page===6&&$('details[open]'))&&!(page===7&&document.activeElement?.id==='folder'&&state.ok&&!state.active))render();
 else {const pending=notices(state).filter(r=>r[0]).length;badge.textContent=pending||'0';tile.dataset.tone=!state.ok?'neutral':pending?'warn':'ok';stamp.textContent=state.ok?'ClamAV · '+when(state.time):'Status unavailable'}
}
async function start(){
 const root=selected;
 if(reading){feedback='Status is refreshing. Try again in a moment.';render();return}if(preview||busy||!state.ok||state.active||!root||!state.folders.includes(root))return;
 if(!confirm('Start a detection-only scan of '+root+'?'))return;
 busy=true;feedback='Checking the folder and scanner…';render();
 try{
 const [status,storage,health,home]=await Promise.all([json('/api/status'),json('/api/storage'),json('/health'),api('/')]);
 if(status.active!==null||!allowed(storage).includes(root)||health.ok!==true||health.clamav!=='PONG')throw Error();
 const meta=new DOMParser().parseFromString(await home.text(),'text/html').querySelector('meta[name="dashboard-action-token"]');
 if(!meta||!meta.content)throw Error();
 const r=await api('/api/scans',{method:'POST',headers:{'Content-Type':'application/json','X-Dashboard-Token':meta.content},body:JSON.stringify({root})});
 if(r.status!==202||!(await r.json()).scan)throw Error();
 feedback='Scan accepted. Check history when it finishes.'
 }catch{feedback='Scan not confirmed. Check the running job and history before trying again.'}
 finally{busy=false;selected='';await refresh();if(page===7)render()}
}
main.addEventListener('click',e=>{
 const b=e.target.closest('button');if(!b)return;
 if(b.dataset.go!==undefined)show(+b.dataset.go);
 if(b.dataset.filter!==undefined)show(4,+b.dataset.filter);
 if(b.id==='large'){large=!large;document.body.classList.toggle('large',large);render()}
 if(b.id==='refresh')refresh();
 if(b.id==='clear'){dock=null;render()}
 if(b.id==='scan')start()
});
main.addEventListener('change',async e=>{
 if(e.target.id==='folder'){selected=e.target.value===''?'':state.folders?.[Number(e.target.value)]||'';$('#scan').disabled=!selected}
 if(e.target.id==='report'){
 try{
 const file=e.target.files[0];if(!file||file.size>5000000)throw Error();
 const payload=(await file.text()).split('id="payload" type="text/plain">')[1].split('<')[0];
 const raw=JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(payload),c=>c.charCodeAt(0))));
 if(!raw.preview||raw.live||!Array.isArray(raw.items)||raw.items.length>500)throw Error();
 const items=raw.items.map(v=>{if(typeof v.name!=='string'||typeof v.detail!=='string'||!['High','Review','Info'].includes(v.priority)||!Array.isArray(v.flags)||!v.flags.every(i=>Number.isInteger(i)&&i>=1&&i<=5))throw Error();return {name:v.name,detail:v.detail,priority:v.priority,flags:v.flags}});
 dock={preview:true,live:false,ts:0,items,events:[]};if(page===2)render()
 }catch{if($('#reportError'))$('#reportError').textContent='Choose the saved ZimaShield 0.4.1 HTML report.'}
 }
});
show(0);
if(!preview){refresh();setInterval(()=>{if(!document.hidden)refresh()},15000);if(document.addEventListener)document.addEventListener('visibilitychange',()=>{if(!document.hidden)refresh()})}

let interactionAt=0;async function touchAccount(){if(Date.now()-interactionAt<60000)return;interactionAt=Date.now();try{const r=await json('/account/activity-token');await fetch('/account/activity',{method:'POST',headers:{'X-Account-CSRF':r.csrf},credentials:'same-origin'});}catch{}}
document.addEventListener('pointerdown',touchAccount);document.addEventListener('keydown',touchAccount);
