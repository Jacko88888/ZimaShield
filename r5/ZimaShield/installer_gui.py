#!/usr/bin/env python3
"""Graphical local installer for a Linux desktop; uses the OS administrator prompt and never exposes a network installer."""
import tkinter as tk
from tkinter import ttk,filedialog,messagebox
from pathlib import Path
import os,sys,json,tempfile,subprocess,threading,secrets,hashlib,ssl
BASE=Path(__file__).resolve().parent
app=tk.Tk();app.title('ZimaShield · Private installation');app.geometry('820x720')
frm=ttk.Frame(app,padding=20);frm.pack(fill='both',expand=True)
ttk.Label(frm,text='ZimaShield v0.7.0 — Private installation',font=('TkDefaultFont',19,'bold')).pack(anchor='w')
ttk.Label(frm,text='Choose existing storage folders and a new persistent application directory. No public port or Docker socket is exposed.',wraplength=760).pack(anchor='w',pady=8)
fields={};grid=ttk.Frame(frm);grid.pack(fill='x')
def field(label,name,default='',folder=False):
 r=len(fields);ttk.Label(grid,text=label).grid(row=r,column=0,sticky='w',pady=3);v=tk.StringVar(value=default);fields[name]=v;ttk.Entry(grid,textvariable=v).grid(row=r,column=1,sticky='ew',padx=8)
 if folder:ttk.Button(grid,text='Browse…',command=lambda:v.set(filedialog.askdirectory() or v.get())).grid(row=r,column=2)
field('New persistent state directory','state');field('Project name','project','zimashield');field('Private host IP','ip');field('Trusted client CIDR (/24 or narrower)','allow');field('Time zone','timezone','UTC')
for n in ('downloads','incoming','construction','documents','gallery','media','photos'):field(n.capitalize()+(' (required)' if n in ('downloads','incoming') else ' (optional)'),n,folder=True)
grid.columnconfigure(1,weight=1)
phone=tk.BooleanVar();ttk.Checkbutton(frm,text='Prepare a new private, authenticated ntfy service (optional)',variable=phone).pack(anchor='w',pady=8)
status=tk.StringVar(value='Ready to prepare a new installation; existing projects are rejected.')
ttk.Label(frm,textvariable=status,wraplength=760).pack(anchor='w',pady=8)
claim=secrets.token_urlsafe(32);subscriber=secrets.token_urlsafe(24);public_ca=None;claim_saved=False
def save_claim():
 global claim_saved
 dest=filedialog.asksaveasfilename(initialfile='ZimaShield-owner-setup-code.txt',defaultextension='.txt')
 if dest:
  try:
   fd=os.open(dest,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
   with os.fdopen(fd,'w') as f:f.write(claim+'\n')
   claim_saved=True
   status.set('Owner code saved privately. Keep it offline; paste only into the setup wizard.')
  except FileExistsError:messagebox.showerror('File exists','Choose a new private filename.')
ttk.Button(frm,text='Save private owner setup code',command=save_claim).pack(anchor='w')
def save_private_text(name,text):
 dest=filedialog.asksaveasfilename(initialfile=name)
 if not dest:return
 try:
  fd=os.open(dest,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
  with os.fdopen(fd,'w') as f:f.write(text)
  status.set('Saved the selected file.')
 except FileExistsError:messagebox.showerror('File exists','Choose a new filename.')
def save_phone():
 if not phone.get():messagebox.showinfo('Optional phone alerts','Select Prepare private ntfy first.');return
 save_private_text('ZimaShield-phone-enrolment.txt','Private username: subscriber\nPassword: '+subscriber+'\nTopic: zimashield-alerts\nKeep private. Only usable after successful installation.\n')
def save_ca():
 if public_ca is None:messagebox.showinfo('Certificate not ready','Install first. The public certificate is returned only after verification.');return
 save_private_text('ZimaShield-LAN-CA.crt',public_ca)
 status.set('Public CA SHA-256: '+hashlib.sha256(ssl.PEM_cert_to_DER_cert(public_ca)).hexdigest().upper())
ttk.Button(frm,text='Save private phone enrolment',command=save_phone).pack(anchor='w')
ttk.Button(frm,text='Save public CA certificate',command=save_ca).pack(anchor='w')
def install():
 if not claim_saved:messagebox.showerror('Save the owner code first','The one-time setup code is needed to register the owner.');return
 if not messagebox.askyesno('Authorise new installation','Install a new private ZimaShield project and its scheduled monitor on this host? An administrator approval dialog will appear. Existing projects are never replaced.'):return
 req={k:fields[k].get() for k in ('state','project','ip','allow','timezone')}
 req['folders']={k:fields[k].get() for k in ('downloads','incoming','construction','documents','gallery','media','photos') if fields[k].get()}
 req['claim_sha256']=hashlib.sha256(claim.encode()).hexdigest();req['prepare_phone']=phone.get()
 if phone.get():req['subscriber_password']=subscriber
 if not req['state'] or not req['ip'] or not req['allow'] or not {'downloads','incoming'}<=req['folders'].keys():messagebox.showerror('Missing fields','Select required folders, new state path and private interface.');return
 button.configure(state='disabled');status.set('Waiting for OS administrator approval. Official images and dependencies may take several minutes.')
 def worker():
  global public_ca
  try:
   args=[sys.executable,str(BASE/'install_host.py'),'--request','-']
   if os.geteuid()!=0:args=['pkexec']+args
   result=subprocess.run(args,input=json.dumps(req),stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
   if result.returncode==0:
    marker=result.stdout.split('ZIMASHIELD_PUBLIC_CA_BEGIN\n',1)
    if len(marker)==2:
     public_ca=marker[1].split('ZIMASHIELD_PUBLIC_CA_END',1)[0]
    summary='Installation ready. Save the public CA, trust it locally, then open https://'+req['ip']+':8099.'
   else:summary='Installer stopped; '+result.stdout[-900:]
   app.after(0,lambda:status.set(summary))
  except Exception as e:
   message='Installation unavailable: '+str(e)
   app.after(0,lambda:status.set(message))
  finally:app.after(0,lambda:button.configure(state='normal'))
 threading.Thread(target=worker,daemon=True).start()
button=ttk.Button(frm,text='Install new private ZimaShield',command=install);button.pack(anchor='w',pady=10)
ttk.Label(frm,text='After installation, use the setup code in your browser. Save the one-time recovery code when prompted. Do not bypass certificate warnings.',wraplength=760).pack(anchor='w',pady=4)
app.mainloop()
