"""Offline strict JSON, JCS and local catalog validation; no execution authority."""
from __future__ import annotations
import decimal
import hashlib
import json
import math
import re
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if __package__ != 'veraxiv.contracts':
    sys.path.insert(0, str(Path(__file__).resolve().parents[4]))
MAX_BYTES = 1048576
KINDS = ('action-intent', 'delegation-grant', 'policy-bundle', 'policy-activation',
         'policy-decision', 'approval-record', 'execution-authorization',
         'execution-admission', 'evidence-record', 'execution-receipt', 'log-checkpoint')


class Invalid(ValueError):
    """Bounded diagnostic; never includes input values."""


def fail(code='Schema'):
    raise Invalid(code)


def parse(raw: bytes):
    if len(raw) > MAX_BYTES:
        fail('Limit')

    def number(token):
        try:
            exact = decimal.Decimal(token)
            value = float(token)
        except (decimal.InvalidOperation, OverflowError, ValueError):
            fail("Number")
        if not math.isfinite(value) or (exact == exact.to_integral_value() and abs(exact) > 9007199254740991):
            fail('Number')
        return value

    def pairs(items):
        result = {}
        if len(items) > 256:
            fail('Limit')
        for key, value in items:
            if key in result:
                fail('DuplicateKey')
            result[key] = value
        return result

    try:
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=pairs,
                           parse_int=number, parse_float=number,
                           parse_constant=lambda _: fail('Number'))
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        fail('Json')
    count = 0

    def bounds(v, depth=0):
        nonlocal count
        count += 1
        if count > 16384:
            fail('Limit')
        if isinstance(v, str):
            try:
                if len(v.encode('utf-8')) > 65536:
                    fail('Limit')
            except UnicodeError:
                fail('Json')
        elif isinstance(v, (dict, list)):
            if depth >= 32 or (isinstance(v, list) and len(v) > 1024):
                fail('Limit')
            if isinstance(v, dict):
                for key, item in v.items():
                    # Keys do not count as JSON values.
                    try:
                        if len(key.encode('utf-8')) > 65536:
                            fail('Limit')
                    except UnicodeError:
                        fail('Json')
                    bounds(item, depth + 1)
            else:
                for item in v:
                    bounds(item, depth + 1)
    bounds(value)
    return value


def numeric(value):
    if value == 0:
        return '0'
    text = repr(float(value)).lower()
    sign = '-' if text.startswith('-') else ''
    text = text.lstrip('-')
    coefficient, _, exponent = text.partition('e')
    exponent = int(exponent or 0)
    whole, _, fraction = coefficient.partition('.')
    digits = (whole + fraction).rstrip('0')
    point = len(whole) + exponent
    if 1e-6 <= abs(value) < 1e21:
        if point <= 0:
            return sign + '0.' + '0' * -point + digits
        if point >= len(digits):
            return sign + digits + '0' * (point - len(digits))
        return sign + digits[:point] + '.' + digits[point:]
    exp = point - 1
    return sign + digits[0] + ('.' + digits[1:] if len(digits) > 1 else '') + 'e' + ('+' if exp >= 0 else '-') + str(abs(exp))


def render(value):
    if value is None:
        return 'null'
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, (int, float)):
        return numeric(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, separators=(',', ':'))
    if isinstance(value, list):
        return '[' + ','.join(render(v) for v in value) + ']'
    return '{' + ','.join(render(k) + ':' + render(value[k]) for k in sorted(value, key=lambda k: k.encode('utf-16-be'))) + '}'


def canonicalize(raw: bytes):
    data = render(parse(raw)).encode('utf-8')
    if len(data) > MAX_BYTES:
        fail('Limit')
    return data


def object_digest(kind, raw):
    if kind not in KINDS + ('delegation-root-authority', 'delegation-agent-ceiling', 'delegation-state'):
        fail('Domain')
    return 'sha256:' + hashlib.sha256(f'veraxiv:{kind}:v1\0'.encode() + canonicalize(raw)).hexdigest()


def timestamp(value):
    if not isinstance(value, str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z', value):
        fail()
    year, month, day = int(value[:4]), int(value[5:7]), int(value[8:10])
    hour, minute, second = int(value[11:13]), int(value[14:16]), int(value[17:19])
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    days = [31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    if not 1 <= month <= 12 or not 1 <= day <= days[month-1] or hour > 23 or minute > 59 or second > 59:
        fail()
    # Parsed UTC components order instants without locale or datetime coercion.
    # Python datetime excludes RFC3339 year 0000, so preserve it explicitly.
    return year, month, day, hour, minute, second, int(value[20:23])


def equal(a, b):
    # JSON Schema distinguishes booleans from numbers, unlike Python equality.
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(equal(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(equal(x, y) for x, y in zip(a, b))
    return a == b


_BUNDLED_CATALOG = Path(__file__).with_name('catalog.json')
if _BUNDLED_CATALOG.is_file():
    SCHEMAS = json.loads(_BUNDLED_CATALOG.read_text())
else:
    SCHEMAS = {p.name.removesuffix('.schema.json'): json.loads(p.read_text()) for p in (ROOT/'json-schema/v1').glob('*.json')}
KEYWORDS = {'$schema', '$id', 'title', '$ref', 'type', 'const', 'enum', 'oneOf', 'allOf', 'if', 'then', 'else', 'required', 'properties', 'additionalProperties', 'maxProperties', 'items', 'minItems', 'maxItems', 'uniqueItems', 'minLength', 'maxLength', 'pattern', 'format', 'minimum', 'maximum'}


def check(schema, value):
    if set(schema) - KEYWORDS:
        fail('Unsupported')
    if '$ref' in schema:
        ref = schema['$ref']
        if not ref.startswith('veraxiv://schemas/'):
            fail('Unsupported')
        parts = ref.split('/')
        if len(parts) != 5 or parts[2] != 'schemas':
            fail('Unsupported')
        name, version = parts[3], parts[4]
        if version == '1.1':
            name += '-v1-1'
        elif version != '1.0':
            fail('Unsupported')
        validate_value(name, value)
        return
    if 'oneOf' in schema:
        valid = 0
        for branch in schema['oneOf']:
            try:
                check(branch, value)
                valid += 1
            except Invalid:
                pass
        if valid != 1:
            fail()
    for branch in schema.get('allOf', []):
        check(branch, value)
    if 'if' in schema:
        try:
            check(schema['if'], value)
            passed = True
        except Invalid:
            passed = False
        check(schema.get('then' if passed else 'else', {}), value)
    if 'const' in schema and not equal(schema['const'], value):
        fail()
    if 'enum' in schema and not any(equal(value, v) for v in schema['enum']):
        fail()
    typ = schema.get('type')
    types = {'object': isinstance(value, dict), 'array': isinstance(value, list), 'string': isinstance(value, str), 'boolean': isinstance(value, bool), 'null': value is None, 'number': type(value) in (int, float), 'integer': type(value) in (int, float) and float(value).is_integer() and abs(value) <= 9007199254740991}
    if typ is not None and not types.get(typ, False):
        fail()
    if isinstance(value, dict):
        if set(schema.get('required', [])) - value.keys() or len(value) > schema.get('maxProperties', 256):
            fail()
        props = schema.get('properties', {})
        for key, item in value.items():
            if key in props:
                check(props[key], item)
            elif schema.get('additionalProperties') is False:
                fail()
    elif isinstance(value, list):
        if not schema.get('minItems', 0) <= len(value) <= schema.get('maxItems', 1024):
            fail()
        if schema.get('uniqueItems') and any(any(equal(v, earlier) for earlier in value[:i]) for i, v in enumerate(value)):
            fail()
        if 'items' in schema:
            for item in value:
                check(schema['items'], item)
    elif isinstance(value, str):
        if not schema.get('minLength', 0) <= len(value) <= schema.get('maxLength', 65536):
            fail()
        if 'pattern' in schema and not re.fullmatch(schema['pattern'].removeprefix('^').removesuffix('$'), value, flags=re.ASCII):
            fail()
        if schema.get('format') == 'date-time':
            timestamp(value)
    elif type(value) in (int, float):
        if not math.isfinite(value) or not schema.get('minimum', -math.inf) <= value <= schema.get('maximum', math.inf):
            fail()


def validate_value(name, value):
    if name not in SCHEMAS:
        fail('Unsupported')
    check(SCHEMAS[name], value)
    semantics(name, value)
    return value


def semantics(name, value):
    if isinstance(value, dict):
        def ordered(earlier, later, strict=False):
            if earlier in value and later in value:
                a, b = timestamp(value[earlier]), timestamp(value[later])
                if a > b or (strict and a == b):
                    fail('Semantic')
        if __package__ == 'veraxiv.contracts':
            from .semantics import TIMESTAMP_ORDERS, validate_predicates
        else:
            from packages.contracts.generated.python.semantics import TIMESTAMP_ORDERS, validate_predicates
        for a, b, strict in TIMESTAMP_ORDERS:
            ordered(a, b, strict)
        validate_predicates(name, value)
        if name == 'github-release-normalization-request':
            native = value['native_request']
            tag = native['tag']
            if any(native[key] == '0'*40 for key in ('expected_merge_commit', 'expected_pr_head_commit')) or '..' in tag or tag.endswith(('.', '.lock')) or native['artifact_digest'] != value['artifact_refs'][0]['digest']:
                fail('Semantic')
        if name in ('action-intent', 'action-proposal') and value.get('action_type') == 'code.release':
            tag = value['resource']['tag']
            if any(value['parameters'][key] == '0'*40 for key in ('expected_merge_commit', 'expected_pr_head_commit')) or '..' in tag or tag.endswith(('.', '.lock')) or value['parameters']['artifact_digest'] != value['artifact_refs'][0]['digest']:
                fail('Semantic')
        if value.get('type') == 'integer_range' and value['minimum'] > value['maximum']:
            fail('Semantic')
        if name in ('action-intent', 'action-proposal') and value.get('action_type') in ('deploy.promote', 'deploy.rollback'):
            traffic = value['parameters']['traffic']
            revisions = [v['revision'] for v in traffic]
            if len(set(revisions)) != len(revisions) or sum(v['percent'] for v in traffic) != 100 or value['parameters']['revision'] not in revisions:
                fail('Semantic')
        if name == 'key-history':
            import base64
            seen = set()
            for key in value['keys']:
                if key['key_id'] in seen or timestamp(key['not_before']) >= timestamp(key['not_after']):
                    fail('Semantic')
                seen.add(key['key_id'])
                try:
                    public = base64.b64decode(key['public_key'] + '=' * (-len(key['public_key']) % 4), altchars=b'-_', validate=True)
                except ValueError:
                    fail('Semantic')
                if base64.urlsafe_b64encode(public).decode().rstrip('=') != key['public_key'] or (key['algorithm'] == 'Ed25519' and len(public) != 32) or (key['algorithm'] == 'P256' and (len(public) != 65 or public[0] != 4)):
                    fail('Semantic')
        for item in value.values():
            semantics('', item)
    elif isinstance(value, list):
        refs = {}
        for item in value:
            if isinstance(item, dict) and 'id' in item and 'digest' in item:
                if item['id'] in refs and refs[item['id']] != item['digest']:
                    fail('Semantic')
                refs[item['id']] = item['digest']
            semantics('', item)


def validate(name, raw):
    return validate_value(name, parse(raw))


def validate_structure(name, raw):
    """Structural-only oracle, deliberately distinct from full validation."""
    value = parse(raw)
    if name not in SCHEMAS:
        fail("Unsupported")
    check(SCHEMAS[name], value)
    return value


if __name__ == '__main__':
    import sys
    try:
        data = sys.stdin.buffer.read(MAX_BYTES + 1)
        operation = sys.argv[1] if len(sys.argv) > 1 else 'canonicalize'
        if operation == 'canonicalize':
            result = canonicalize(data)
        elif operation == 'digest':
            result = object_digest(sys.argv[2], data).encode()
        else:
            validate(operation, data)
            result = canonicalize(data)
        sys.stdout.buffer.write(result)
    except (Invalid, IndexError) as error:
        sys.stderr.write(json.dumps({'operation': 'contracts', 'code': str(error) if isinstance(error, Invalid) else 'Argument'}) + '\n')
        sys.exit(1)
