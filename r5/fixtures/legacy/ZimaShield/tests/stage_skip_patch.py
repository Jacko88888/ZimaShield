"""Generate a staged dashboard source in a fresh path, never patching the live file."""
import argparse
import ast
import hashlib
from pathlib import Path

PIN='2b807764b5390870a110f79b7f435f1f0a8f34f59ecb0fb4d0dd9338725bfbe1'

def find_func(tree,name):
    found=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==name]
    if len(found)!=1:raise ValueError(f'Expected one {name} function')
    return found[0]

def transform(raw,*,expected_hooks=5):
    text=raw.decode('utf-8')
    tree=ast.parse(text)
    lines=raw.splitlines(keepends=True)
    offsets=[0]
    for line in lines:offsets.append(offsets[-1]+len(line))
    edits=[]
    def pos(line,col=0):return offsets[line-1]+col
    def insert(line,code):edits.append((pos(line),pos(line),code.encode()))
    def replace(node,code):
        edits.append((pos(node.lineno,node.col_offset),pos(node.end_lineno,node.end_col_offset),code.encode()))
    def name(expr,s):return isinstance(expr,ast.Name) and expr.id==s
    def attr(expr,base,key):return isinstance(expr,ast.Attribute) and name(expr.value,base) and expr.attr==key
    # Guard that mutating scan paths cannot silently bypass audit or change exclusions.
    hooks=[]
    for n in ast.walk(tree):
        if (isinstance(n,ast.Call) and name(n.func,'record_limited') and len(n.args)==2
            and not n.keywords and attr(n.args[0],'job','skipped_details')):
            hooks.append(n)
            detail=ast.get_source_segment(text,n.args[1])
            replace(n,f'_zs_ledger.observe(job, {detail}, record_limited)')
    increments=[n for n in ast.walk(tree) if isinstance(n,ast.AugAssign) and attr(n.target,'job','skipped')]
    if len(hooks)!=expected_hooks or len(increments)!=expected_hooks or any(
           not isinstance(n.op,ast.Add) or not isinstance(n.value,ast.Constant) or n.value.value!=1 for n in increments):
        raise ValueError('Unexpected skip recording sites')
    generic=[n for n in ast.walk(tree) if isinstance(n,ast.Call) and name(n.func,'skipped') and len(n.args)==2 and
             isinstance(n.args[1],ast.Constant) and n.args[1].value=='Not a single-link regular file within stream limit']
    if len(generic)!=1:raise ValueError('Unmatched scheduled metadata reason')
    replace(generic[0].args[1],"_zs_reason(st,_SMS) or 'Metadata eligibility changed'")
    save=find_func(tree,'save_job')
    withs=[n for n in save.body if isinstance(n,ast.With)]
    if len(withs)!=1 or len(withs[0].items)!=1 or not name(withs[0].items[0].optional_vars,'connection'):
        raise ValueError('Unexpected save transaction')
    last=withs[0].body[-1]
    if not isinstance(last,ast.Expr) or not isinstance(last.value,ast.Call) or not attr(last.value.func,'connection','execute'):
        raise ValueError('Unexpected terminal state save')
    first_sql=withs[0].body[0]
    insert(first_sql.lineno,' '*first_sql.col_offset+'if not connection.in_transaction:\n'
           +' '*(first_sql.col_offset+4)+'connection.execute("BEGIN IMMEDIATE")\n')
    insert(last.end_lineno+1,' ' * last.col_offset + '_zs_ledger.commit_job(connection, job, snapshot["skipped"])\n')
    row=find_func(tree,'row_to_scan')
    last=row.body[-1]
    if not isinstance(last,ast.Return) or not name(last.value,'item'):raise ValueError('Unexpected history adapter')
    indent=' '*last.col_offset
    insert(last.lineno,indent+'with db_connection() as _zs_read:\n'+indent+'    _zs_counts = _zs_ledger.summary(_zs_read,item["id"],item["skipped"])\n'
           +indent+'if _zs_counts is not None:\n'+indent+'    item["skip_reason_counts"] = _zs_counts\n')
    first=next(n for n in tree.body if isinstance(n,(ast.Import,ast.ImportFrom)) and not
               (isinstance(n,ast.ImportFrom) and n.module=='__future__'))
    insert(first.lineno,'import skip_ledger as _zs_ledger\nfrom skip_audit import file_reason as _zs_reason\n')
    for start,stop,repl in sorted(edits,reverse=True):raw=raw[:start]+repl+raw[stop:]
    compile(raw,'staged-app.py','exec')
    return raw

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source',type=Path);parser.add_argument('fresh_directory',type=Path)
    args=parser.parse_args()
    old=args.source.resolve(strict=True)
    raw=old.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=PIN:raise ValueError('Live source is not the pinned build')
    if not args.fresh_directory.is_absolute():raise ValueError('Use an absolute private staging directory')
    out=transform(raw)
    args.fresh_directory.mkdir(mode=0o700,exist_ok=False)
    with (args.fresh_directory/'app.py').open('xb') as f:f.write(out)
    print('Generated staged source only:',hashlib.sha256(out).hexdigest())
if __name__=='__main__':main()
