"""Language-neutral record-local predicates and timestamp relationships.

Schema validation precedes these rules. Store/authority/current-state predicates
are deliberately absent. Native traffic/key/reference operators are dispatched
by the runtimes and separately exercised across languages.
"""
import json
from pathlib import Path
import os
import subprocess


def field(name): return ['field', name]
def literal(value): return ['literal', value]
def eq(name, value): return ['eq', field(name), literal(value)]
def present(name): return ['present', name]
def neg(expr): return ['not', expr]
def both(*args): return ['and', *args]
def either(*args): return ['or', *args]
def member(name, values): return either(*(eq(name, v) for v in values))

TIMESTAMP_ORDERS = [(a, 'expires_at', True) for a in ('created_at','issued_at','not_before','approved_at','collected_at')] + [('observed_at','collected_at',False),('started_at','completed_at',False),('issued_at','admitted_at',False),('admitted_at','expires_at',True),('issued_at','not_before',False)]
RULES = {
 'inclusion-proof': [(literal(True), ['lt',field('leaf_index'),field('tree_size')])],
 'consistency-proof': [(literal(True), ['le',field('old_tree_size'),field('new_tree_size')])],
 'reconciliation-result': [(eq('status','VERIFIED'),both(present('after'),['eq',field('desired_state_digest'),field('observed_state_digest')]))],
 'action-state': [
  (neg(eq('lifecycle','EVALUATING')),both(eq('execution','NOT_STARTED'),eq('reconciliation','NOT_STARTED'))),
  (eq('execution','CLAIMED'),both(eq('normalization_complete',True),eq('authorization','ALLOW'))),
  (member('execution',['NOT_STARTED','CLAIMED']),eq('reconciliation','NOT_STARTED')),
  (neg(eq('reconciliation','NOT_STARTED')),either(present('dispatch_evidence'),present('external_execution_evidence'))),
  (eq('reconciliation','VERIFIED'),both(eq('execution','EXECUTED'),['nonempty','trusted_observations'])),
  (eq('authorization','ALLOW'),eq('normalization_complete',True)),
  (neg(eq('receipt','NOT_ISSUED')),present('signed_snapshot')),
  (eq('receipt','COMMITTED'),both(present('log_inclusion'),present('checkpoint'))),
 ],
 'execution-record': [
  (member('execution_status',['NOT_STARTED','CLAIMED']),eq('reconciliation_status','NOT_STARTED')),
  (eq('reconciliation_status','VERIFIED'),both(eq('execution_status','EXECUTED'),present('post_state'),eq('actual_capability','L4'))),
 ],
}
RULES['execution-receipt'] = RULES['execution-record'] + [
 (eq('assurance',a),eq('actual_capability',l)) for a,l in {'OBSERVE_ONLY':'L0','ADVISORY':'L1','PRE_EXECUTION_GATE':'L2','SDK_GATED':'L2','MANAGED_EXECUTION':'L3','MANAGED_EXECUTION_WITH_RECONCILIATION':'L4'}.items()]


def inverse(node):
    op,*args=node
    if op=='not': return args[0]
    if op=='literal' and isinstance(args[0],bool): return literal(not args[0])
    if op in ('and','or'): return ['or' if op=='and' else 'and', *(inverse(a) for a in args)]
    if op in ('eq','lt','le'): return [{'eq':'ne','lt':'ge','le':'gt'}[op],*args]
    return ['not',node]


def artifacts():
    result = {'fixtures/compatibility/semantic-rules-1.0.json': (json.dumps({'timestamp_orders':TIMESTAMP_ORDERS,'predicates':RULES},sort_keys=True,indent=2)+'\n').encode()}
    for lang in ('python','typescript','go','rust'):
        def expr(node):
            op,*args=node
            if op=='literal':
                if isinstance(args[0],bool): return { 'python':str(args[0]), 'typescript':str(args[0]).lower(), 'go':str(args[0]).lower(), 'rust':str(args[0]).lower() }[lang]
                return json.dumps(args[0])
            if op=='field':
                key=json.dumps(args[0]); return {'python':f'v.get({key})', 'typescript':f'v[{key}]', 'go':f'v[{key}]', 'rust':f'v[{key}]'}[lang]
            if op=='present':
                key=json.dumps(args[0]); return {'python':f'{key} in v', 'typescript':f'own(v,{key})', 'go':f'has(v,{key})', 'rust':f'v.get({key}).is_some()'}[lang]
            if op=='nonempty':
                key=json.dumps(args[0]); return {'python':f'bool(v.get({key}))', 'typescript':f'Array.isArray(v[{key}]) && v[{key}].length > 0', 'go':f'len(list(v[{key}])) > 0', 'rust':f'v[{key}].as_array().is_some_and(|a| !a.is_empty())'}[lang]
            if op=='not':
                if args[0][0] in ('eq','lt','le','and','or','not','literal'): return expr(inverse(args[0]))
                if lang=='rust' and args[0][0]=='present': return f'v.get({json.dumps(args[0][1])}).is_none()'
                return '('+('not ' if lang=='python' else '!')+'('+expr(args[0])+'))'

            if op in ('and','or'):
                symbol={'and': ' and ' if lang=='python' else ' && ', 'or':' or ' if lang=='python' else ' || '}[op]
                return '('+symbol.join('('+expr(a)+')' for a in args)+')'
            if op in ('lt','le','gt','ge'):
                parts=[expr(a) for a in args]
                if lang=='rust': parts=[p+'.as_f64().ok_or(Error::Semantic)?' for p in parts]
                if lang=='go': parts=['number('+p+')' for p in parts]
                return '('+parts[0]+{'lt':' < ','le':' <= ','gt':' > ','ge':' >= '}[op]+parts[1]+')'
            if op in ('eq','ne'): return '('+expr(args[0])+({'eq':' == ','ne':' != '}[op] if lang in ('python','rust','go') else {'eq':' === ','ne':' !== '}[op])+expr(args[1])+')'
            raise ValueError(op)
        if lang=='python':
            text='# Generated record-local predicates; called after schema validation.\nfrom ...runtime.python.contracts import fail\nTIMESTAMP_ORDERS = '+repr(TIMESTAMP_ORDERS)+'\n\ndef validate_predicates(name, v):\n'
            for name,rules in RULES.items():
                text+=f'    if name == "{name}":\n'
                for when,require in rules: text+=f'        if {expr(when)} and not ({expr(require)}):\n            fail("Semantic")\n'
            path='generated/python/semantics.py'
        elif lang=='typescript':
            text='// Generated record-local predicates.\nimport { Invalid } from "../../runtime/typescript/canonical";\nconst own = (v:any,k:string) => Object.prototype.hasOwnProperty.call(v,k);\nexport const timestampOrders = '+json.dumps(TIMESTAMP_ORDERS)+' as const;\nexport function validatePredicates(name:string,v:any):void {\n'
            for name,rules in RULES.items():
                text+=f' if(name === "{name}") {{\n'
                for when,require in rules: text+=f'  if({expr(when)} && !({expr(require)})) throw new Invalid("Semantic");\n'
                text+=' }\n'
            text+='}\n';path='generated/typescript/semantics.ts'
        elif lang=='go':
            text='// Code generated by tools/generate.py; DO NOT EDIT.\npackage conformance\nvar timestampOrders = [][3]string{'+','.join('{'+json.dumps(a)+','+json.dumps(b)+','+json.dumps('strict' if c else '')+'}' for a,b,c in TIMESTAMP_ORDERS)+'}\nfunc validatePredicates(name string,v map[string]any) error {\n'
            for name,rules in RULES.items():
                text+=f' if name == "{name}" {{\n'
                for when,require in rules: text+=f'  if {expr(when)} && !({expr(require)}) {{ return invalid("Semantic") }}\n'
                text+=' }\n'
            text+=' return nil\n}\n';path='runtime/go/semantics_generated.go'
        else:
            text='// Generated record-local predicates.\nuse crate::{Error,Result};\nuse serde_json::Value;\npub const TIMESTAMP_ORDERS: &[(&str,&str,bool)] = &['+','.join('('+json.dumps(a)+','+json.dumps(b)+','+str(c).lower()+')' for a,b,c in TIMESTAMP_ORDERS)+'];\npub fn validate_predicates(name:&str,v:&Value)->Result<()> {\n match name {\n'
            for name,rules in RULES.items():
                text+=f' "{name}" => {{\n'
                for when,require in rules:
                    bad = inverse(require)
                    condition = bad if when==literal(True) else both(when,bad)
                    code=expr(condition)
                    if code.startswith('(') and code.endswith(')'): code=code[1:-1]
                    text+=f'  if {code} {{ return Err(Error::Semantic); }}\n'
                text+=' }\n'
            text+=' _ => {}\n }\n Ok(())\n}\n';path='generated/rust/src/semantics.rs'
        data=text.encode()
        root=Path(__file__).resolve().parents[3]
        if lang=='go': data=subprocess.run([os.environ.get('GOFMT', 'gofmt')],input=data,capture_output=True,check=True).stdout
        if lang=='rust': data=subprocess.run([os.environ.get('RUSTFMT', 'rustfmt'),'--edition','2024','--emit','stdout'],input=data,capture_output=True,check=True).stdout
        result[path]=data
    return result
