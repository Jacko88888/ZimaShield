'use strict';
document.querySelectorAll('[data-toggle]').forEach(b=>b.addEventListener('click',()=>{const el=document.getElementById(b.dataset.toggle);if(!el)return;const show=el.type==='password';el.type=show?'text':'password';b.textContent=show?'Hide':'Show';b.setAttribute('aria-pressed',String(show));}));
const wizard=document.getElementById('wizard');
if(wizard){
  const steps=[...wizard.querySelectorAll('[data-step]')];let current=0;
  function show(n){current=n;steps.forEach((x,i)=>x.hidden=i!==n);wizard.querySelectorAll('[data-indicator]').forEach((x,i)=>{x.classList.toggle('current',i===n);x.setAttribute('aria-current',i===n?'step':'false');});
    if(n===3){const values=new FormData(wizard),r=document.getElementById('review');r.replaceChildren();const fields=[['Account',values.get('username')],['Protected folders',values.getAll('folders').join(', ')],['Downloads & incoming','Every '+values.get('fast')+' minutes'],['Nightly',values.get('night')],['Weekly', ['Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday'][Number(values.get('weekday'))]+' at '+values.get('weekly')],['Phone alerts',values.has('phone')?'Requested (private service required)':'Not requested']];
      for(const [label,value] of fields){const div=document.createElement('div'),strong=document.createElement('strong');strong.textContent=label+': ';div.append(strong,document.createTextNode(value||''));r.append(div);}}
  }
  wizard.querySelectorAll('.next').forEach(b=>b.addEventListener('click',async()=>{if(![...steps[current].querySelectorAll('input,select')].every(e=>e.reportValidity()))return;if(current===0){const error=document.getElementById('owner-verification-error'),data=new URLSearchParams();for(const n of ['csrf','claim','legacy_user','legacy_password'])if(wizard.elements[n])data.set(n,wizard.elements[n].value);b.disabled=true;error.textContent='Verifying owner…';try{const r=await fetch('/account/verify-owner',{method:'POST',body:data,credentials:'same-origin',cache:'no-store'}),v=await r.json();if(!r.ok||!v.ok){error.textContent=v.error||'Owner verification failed.';return;}error.textContent='Owner verified.';}catch{error.textContent='Owner verification unavailable. Try again.';return;}finally{b.disabled=false;}}if(current===1){const p=wizard.elements.password,c=wizard.elements.confirm;if(p.value.length<8||p.value!==c.value){c.setCustomValidity('Passwords must match and contain at least 8 characters.');c.reportValidity();c.setCustomValidity('');return;}}show(Math.min(3,current+1));}));
  wizard.querySelectorAll('.back').forEach(b=>b.addEventListener('click',()=>show(Math.max(0,current-1))));
  wizard.addEventListener('submit',e=>{for(let i=0;i<steps.length;i++){const invalid=[...steps[i].querySelectorAll('input,select')].find(x=>!x.checkValidity());if(invalid){e.preventDefault();show(i);invalid.reportValidity();return;}}});
  if(wizard.elements.timezone && wizard.elements.timezone.value==='UTC'){try{wizard.elements.timezone.value=Intl.DateTimeFormat().resolvedOptions().timeZone||'UTC';}catch{}}
  show(0);
}
const code=document.getElementById('recovery-code');
if(code){
 const saved=document.getElementById('saved-code'),link=document.getElementById('continue-link');
 document.getElementById('download-code').addEventListener('click',()=>{const url=URL.createObjectURL(new Blob(['ZimaShield single-use recovery code\nKeep private and offline.\n\n'+code.textContent.trim()+'\n'],{type:'text/plain'})),a=document.createElement('a');a.href=url;a.download='ZimaShield-recovery-code.txt';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);saved.checked=true;link.setAttribute('aria-disabled','false');});
 saved.addEventListener('change',()=>link.setAttribute('aria-disabled',String(!saved.checked)));
 link.addEventListener('click',e=>{if(!saved.checked)e.preventDefault();});
}
