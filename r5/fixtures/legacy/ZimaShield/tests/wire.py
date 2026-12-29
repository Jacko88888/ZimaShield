"""Generate a separate staged build from the verified original source only."""
import ast,sys,hashlib,shutil
from pathlib import Path
import stage_skip_patch as skip
def instrument(raw):
    tree=ast.parse(raw)
    source=raw.splitlines(keepends=True)
    sites=set();entries=set()
    names={n.name for n in tree.body if isinstance(n,ast.FunctionDef)}
    if not {'run_scan','save_job','is_excluded_name'}<=names:raise ValueError('Worker contract mismatch')
    for n in ast.walk(tree):
        if not isinstance(n,ast.FunctionDef) or not n.args.args or n.args.args[0].arg!='job':continue
        if n.name=='save_job':continue
        if n.name=='run_scan' or any(isinstance(a,ast.Call) and isinstance(a.func,ast.Name) and a.func.id=='save_job' for a in ast.walk(n)):
            entries.add(n.body[0].lineno)
        for a in ast.walk(n):
            if isinstance(a,ast.AugAssign) and ast.unparse(a.target)=='job.files_scanned':
                if a.end_lineno!=a.lineno or ';' in source[a.lineno-1].decode():raise ValueError('Ambiguous progress hook')
                sites.add(a.lineno)
    if not entries or not sites:raise ValueError('Missing scan checkpoints')
    for i,line in enumerate(source,1):
        indent=line[:len(line)-len(line.lstrip())]
        if i in entries:source[i-1]=indent+b'_shield.enter()\n'+line
        if i in sites:source[i-1]+=indent+b'_shield.slice(job)\n'
    # Entry barrier for any additional threaded job targets.
    for a in ast.walk(tree):
        if isinstance(a,ast.Call) and ast.unparse(a.func) in ('threading.Thread','Thread'):
            target=next((k.value for k in a.keywords if k.arg=='target'),None)
            if not isinstance(target,ast.Name):raise ValueError('Inspect thread target')
            fn=skip.find_func(tree,target.id)
            if fn.body[0].lineno not in entries:raise ValueError('Unverified job target '+target.id)
    out=b''.join(source)+b'\nimport bridge as _bridge, sys as _sys, os as _os\n_shield=_bridge.attach(_sys.modules[__name__],_os.environ["SHIELD_CONFIG"])\n'
    compile(out,'app.py','exec')
    return out
def build(old,dest):
    raw=old.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=skip.PIN:raise ValueError('Expected original pinned 0.5.1 backend')
    src=instrument(skip.transform(raw))
    dest.mkdir(mode=0o700,exist_ok=False)
    (dest/'app.py').write_bytes(src)
    base=Path(__file__).resolve().parent
    for name in ('bridge','journal','adapter','watch','priority','skip_ledger','skip_audit'):
        shutil.copyfile(base/(name+'.py'),dest/(name+'.py'))
    shutil.copytree(base/'zimashield',dest/'static'/'zimashield')
    print('Staged overlay only',hashlib.sha256(src).hexdigest())
if __name__=='__main__':build(Path(sys.argv[1]),Path(sys.argv[2]))
