window.addEventListener('message',e=>{
 if(e.origin!==location.origin||e.source!==parent||e.data?.type!=='report')return;

const el=id=>document.getElementById(id),labels=['All','Privileged','Docker socket','Broad writes','Host network','All interfaces'];
const notes=['',
'Privileged mode gives extensive device and kernel access. Verify which devices and capabilities the app needs before narrowing permissions.',
'A process that can use the Docker socket may control the host, even with a read-only mount. Review who can access this app and whether it needs Docker commands.',
'Writable system or storage paths can put many files at risk. Limit access to required folders and use read-only mounts for scanning where possible.',
'This app shares the host network. Check its listening addresses separately and restrict management access to trusted devices.',
'At least one port is bound to all IPv4 or IPv6 interfaces. Confirm which devices need it and check firewall and tunnel policies.'];
let state=JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(e.data.payload),c=>c.charCodeAt(0)))),mode=0,filter=0,failed=false;
const local=ts=>new Date(ts*1000).toLocaleString('en-AU',{timeZone:Intl.DateTimeFormat().resolvedOptions().timeZone,timeZoneName:'short'});
function add(p,t,v,cls=''){let n=document.createElement(t);n.className=cls;n.textContent=v;p.append(n);return n}
function status(){
const old=failed||state.error||Date.now()/1000-state.ts>135||Date.now()/1000-state.ts< -120;
el('stamp').textContent=state.preview?'Saved inventory':(state.live?(old?'STALE · last good check ':!state.watch&&state.sample===2?'Final · ':'Live · '):'Snapshot · ')+local(state.ts);
el('stamp').className=old&&state.live?'warn':'';
el('origin').textContent='ZimaOS  /  '+(state.preview?'Saved inventory · '+state.items.length+' containers':state.watch?'Watch · Check '+state.sample:state.live?(!state.watch&&state.sample===2?'Trial complete · Sample 2 of 2 · browser local time':'SSH trial · Awaiting sample 2 · browser local time'):'Saved report · browser local time')+(state.error?' · Collection failed. Last good data shown.':'')
}
function draw(){
status();const out=el('rows');out.className=mode?'history':'';
out.replaceChildren();el('filters').replaceChildren();
labels.forEach((l,i)=>{let b=add(el('filters'),'button','');add(b,'strong',state.items.filter(x=>!i||x.flags.includes(i)).length);b.append(l);icon(b,i);b.setAttribute('aria-pressed',!mode&&i===filter);b.onclick=()=>{mode=0;filter=i;el('level').value='';draw()}});
el('inventory').setAttribute('aria-pressed',!mode);el('events').setAttribute('aria-pressed',mode===1);
const alerts=state.alerts||[];
el('alerts').setAttribute('aria-pressed',mode===2);el('alerts').textContent='Alerts · '+(state.preview?'—':alerts.length);
el('alerts').className=alerts.length?'hot':'';
document.title=(alerts.length?'('+alerts.length+') ':'')+'ZimaShield · Docker access review';
el('level').hidden=!!mode;el('q').placeholder=mode===2?'Search alerts':mode?'Search changes':'Search container, port or mount';
el('hint').textContent=mode===2?(state.preview?'Saved inventory only. Health and change alerts require live samples.':'Up to 200 alerts, including past issues. The first check records a baseline and reports health problems. Open Containers for current details.'):mode?'Up to 200 changes. History clears on restart. Changes between checks may be missed.':notes[filter];
const term=el('q').value.toLowerCase(),level=el('level').value;
if(mode){let events=(mode===2?alerts:state.events).filter(e=>e[1].toLowerCase().includes(term));el('count').textContent=events.length+(mode===2?' alert':' event')+(events.length===1?'':'s');events.forEach(e=>add(out,'div',local(e[0])+' · '+e[1],'event'));if(!events.length)add(out,'p',mode===2?(state.preview?'No live samples in this preview.':'No matching alerts.'):state.preview?'Preview only. History starts with the first Cube check.':'No matching events.');return}
let shown=state.items.filter(x=>(!filter||x.flags.includes(filter))&&(!level||x.priority===level)&&[x.name,x.detail].join(' ').toLowerCase().includes(term));
el('count').textContent=shown.length+' of '+state.items.length+' containers';
if(!shown.length){out.className='empty';add(out,'p','No matching running containers.')}out.style.setProperty('--n',Math.max(1,Math.ceil(shown.length/2)));

for(const x of shown){
const s=add(out,'button','','item');s.setAttribute('aria-haspopup','dialog');add(s,'span',x.name);add(s,'i',x.priority,x.priority);let pills=add(s,'div','','pills');
if(['unhealthy','restarting'].includes(x.condition))add(pills,'em',x.condition,'flag6');
if(x.extra?.length)add(pills,'em','Access +'+x.extra.length,'flag6');
x.flags.forEach(i=>add(pills,'em',labels[i],'flag'+i));s.onclick=()=>openPanel(x)
}
if(el('detail').open&&activeName){const current=state.items.find(x=>x.name===activeName);if(current)openPanel(current);else el('detail').close()}
}
let activeName='';
function openPanel(x){
activeName=x?x.name:'';
el('title').textContent=x?x.name:'How priorities work';
const body=el('body');body.replaceChildren();
if(x){add(body,'i',x.priority,x.priority);if(x.extra?.length){add(body,'b','Additional access');add(body,'p',x.extra.join(' · '));add(body,'p','Check whether the application needs these settings.')}
if(!x.flags.length&&!x.extra?.length)add(body,'p','No matching access flags in the available data.');
if(state.preview)add(body,'p','Saved inventory only. Health, image IDs and additional access checks require live data.');x.flags.forEach(i=>{add(body,'b',labels[i]);add(body,'p',notes[i])});add(body,'pre',x.detail)}
else {for(const [a,b] of [['High','Privileged mode, possible Docker socket access, host PID sharing, selected extra capabilities or disabled isolation settings.'],['Review','Broad write access, host networking or a port bound to all interfaces.'],['Info','No access flags in the available data.']]){add(body,'i',a,a);add(body,'p',b)}
add(body,'p','These checks do not establish internet access or compromise. Host listeners, indirect access and effective permissions require separate checks. This view does not scan for malware or block traffic.')}
if(!el('detail').open)el('detail').showModal()
}
function icon(b,i){
const paths=['M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z','M12 2l9 4v6q0 6-9 10-9-4-9-10V6z M12 7v6m0 3v.2','M6 8h12v5a6 6 0 0 1-12 0z M9 3v5m6-5v5m-3 11v3','M3 7l3-4h12l3 4v13H3z M3 10h18M7 15h4m5 0h1','M9 2h6v6H9zM2 16h6v6H2zM16 16h6v6h-6zM12 8v4M5 16v-4h14v4','M2 12a10 10 0 1 0 20 0 10 10 0 1 0-20 0 M2 12h20M12 2q-9 10 0 20 9-10 0-20'];
const ns='http://www.w3.org/2000/svg',svg=document.createElementNS(ns,'svg'),p=document.createElementNS(ns,'path');
for(const [k,v] of Object.entries({width:21,height:21,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','stroke-width':1.6,'stroke-linejoin':'round','stroke-linecap':'round','aria-hidden':true}))svg.setAttribute(k,v);
p.setAttribute('d',paths[i]);svg.append(p);b.append(svg)
}
el('close').onclick=()=>el('detail').close();el('about').onclick=()=>openPanel(null);
el('detail').onclick=e=>{if(e.target===el('detail')){const r=e.target.getBoundingClientRect();if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)e.target.close()}};
el('q').oninput=el('level').onchange=draw;el('inventory').onclick=()=>{mode=0;el('q').value='';draw()};el('alerts').onclick=()=>{mode=2;el('q').value='';draw()};el('events').onclick=()=>{mode=1;el('q').value='';draw()};draw();

});