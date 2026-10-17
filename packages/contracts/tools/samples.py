"""Synthetic structurally valid wire samples, never permissions or real evidence."""
from catalog import catalog


def samples():
    schemas = catalog()

    def value(schema, field=''):
        if '$ref' in schema:
            reference = schema['$ref'].split('/')
            name = reference[3] + ('-v1-1' if reference[4] == '1.1' else '')
            return value(schemas[name])
        if 'oneOf' in schema:
            return value(schema['oneOf'][0])
        if 'const' in schema:
            return schema['const']
        if 'enum' in schema:
            return schema['enum'][0]
        typ = schema['type']
        if typ == 'object':
            return {k: value(s, k) for k, s in schema.get('properties', {}).items() if k in schema.get('required', [])}
        if typ == 'array':
            return [value(schema['items']) for _ in range(schema['minItems'])]
        if typ == 'boolean':
            return False
        if typ in ('integer', 'number'):
            return schema.get('minimum', 0)
        if typ == 'string':
            pattern = schema.get('pattern', '')
            if pattern.startswith('^sha256:'):
                return 'sha256:' + 'a'*64
            if field == 'expected_current_image':
                return 'us-docker.pkg.dev/veraxiv-test/app/api@sha256:' + 'a'*64
            if schema.get('format') == 'date-time':
                return '2026-10-07T00:00:00.000Z' if field in ('expires_at', 'not_after') else '2026-10-06T00:00:00.000Z'
            if field == 'public_key':
                return 'A'*43
            if pattern == '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$':
                return 'A'*43
            if pattern == '^[A-Za-z0-9_-]{85}[AQgw]$':
                return 'A'*86
            return 'sample'
        raise ValueError('Unsupported sample schema')
    result = {name: value(s) for name, s in sorted(schemas.items())}
    result['reconciliation-result']['status'] = 'INDETERMINATE'
    return result
