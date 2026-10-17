"""Deterministic schema-to-model generation, independent of installed toolchains.

Types describe wire data only; every runtime entry point must validate first.
No defaults, credential lookup or authorization capability is generated.
"""
import json
import re
import os
from pathlib import Path
import subprocess


def title(text):
    return ''.join(part[:1].upper() + part[1:] for part in re.split('[-_]', text))


def models(schemas):
    outputs = {}
    for language in ('typescript', 'python', 'rust', 'go'):
        definitions = []
        deferred_aliases = []
        emitted = set()

        def emit(name, schema):
            if name in emitted:
                return name
            emitted.add(name)
            if '$ref' in schema:
                reference = schema['$ref'].split('/')
                target = reference[3] + ('-v1-1' if reference[4] == '1.1' else '')
                underlying = title(target)
            elif 'oneOf' in schema:
                variants = [emit(name + 'Variant' + str(i + 1), s) for i, s in enumerate(schema['oneOf'])]
                if language in ('typescript', 'python'):
                    underlying = ' | '.join(variants)
                elif language == 'rust':
                    definitions.append('#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]\n#[serde(untagged)]\npub enum ' + name + ' {\n' + ''.join(f'    Variant{i+1}(Box<{v}>),\n' for i, v in enumerate(variants)) + '}\n')
                    return name
                else:
                    # A union retains the exact bytes until trusted validation.
                    underlying = 'json.RawMessage'
            elif schema.get('type') == 'object' and 'properties' not in schema:
                underlying = {
                    'typescript': 'JsonValue',
                    'python': 'dict[str, Any]',
                    'rust': 'serde_json::Value',
                    'go': 'json.RawMessage',
                }[language]
            elif schema.get('type') == 'object':
                fields = []
                required = set(schema.get('required', []))
                for key, field in schema['properties'].items():
                    typ = field_type(name + title(key), field)
                    optional = key not in required
                    if language == 'typescript':
                        fields.append(f'  readonly {key}{"?" if optional else ""}: {typ};')
                    elif language == 'python':
                        fields.append(f'    {key}: ' + (f'NotRequired[{typ}]' if optional else typ))
                    elif language == 'rust':
                        if optional:
                            fields.append('    #[serde(default, skip_serializing_if = "Option::is_none")]')
                            typ = f'Option<{typ}>'
                        rust_key = 'r#type' if key == 'type' else key
                        fields.append(f'    pub {rust_key}: {typ},')
                    else:
                        if optional:
                            typ = '*' + typ
                        tag = key + (',omitempty' if optional else '')
                        fields.append(f'    {title(key)} {typ} `json:"{tag}"`')
                if language == 'typescript':
                    definition = f'export interface {name} {{\n' + '\n'.join(fields) + '\n}\n'
                elif language == 'python':
                    definition = f'class {name}(TypedDict):\n' + ('\n'.join(fields) or '    pass') + '\n'
                elif language == 'rust':
                    definition = '#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]\n#[serde(deny_unknown_fields)]\npub struct ' + name + ' {\n' + '\n'.join(fields) + '\n}\n'
                else:
                    definition = f'type {name} struct {{\n' + '\n'.join(fields) + '\n}\n'
                definitions.append(definition)
                return name
            else:
                underlying = field_type(name + 'Item', schema)
            if language == 'typescript':
                definitions.append(f'export type {name} = {underlying};\n')
            elif language == 'python':
                # Python evaluates TypeAlias right-hand sides immediately even
                # with postponed annotations. Emit aliases after all concrete
                # TypedDicts so schema-sorted generation cannot create a
                # forward-reference NameError.
                deferred_aliases.append(f'{name}: TypeAlias = {underlying}\n')
            elif language == 'rust':
                definitions.append(f'pub type {name} = {underlying};\n')
            else:
                definitions.append(f'type {name} = {underlying}\n')
            return name

        def field_type(name, schema):
            if '$ref' in schema:
                reference = schema['$ref'].split('/')
                target = reference[3] + ('-v1-1' if reference[4] == '1.1' else '')
                return title(target)
            if 'oneOf' in schema or schema.get('type') == 'object':
                return emit(name, schema)
            if schema.get('type') == 'array':
                item = field_type(name + 'Item', schema['items'])
                return {'typescript': f'ReadonlyArray<{item}>', 'python': f'list[{item}]', 'rust': f'Vec<{item}>', 'go': f'[]{item}'}[language]
            if 'const' in schema or 'enum' in schema:
                values = [schema['const']] if 'const' in schema else schema['enum']
                if language == 'rust' and 'const' in schema and type(schema['const']) is int:
                    return 'u64'
                if language == 'typescript':
                    return ' | '.join(json.dumps(v) for v in values)
                if language == 'python':
                    return 'Literal[' + ', '.join(repr(v) for v in values) + ']'
                kind = 'boolean' if isinstance(values[0], bool) else 'number' if isinstance(values[0], (int, float)) else 'string'
            else:
                kind = schema.get('type')
            mapping = {'string': ['string', 'str', 'String', 'string'], 'boolean': ['boolean', 'bool', 'bool', 'bool'], 'integer': ['number', 'float', 'f64', 'float64'], 'number': ['number', 'float', 'f64', 'float64'], 'null': ['null', 'None', '()', 'json.RawMessage']}
            if kind not in mapping:
                raise ValueError('Unsupported type: ' + str(schema))
            return mapping[kind][('typescript', 'python', 'rust', 'go').index(language)]

        for name, schema in sorted(schemas.items()):
            emit(title(name), schema)
        if language == 'python':
            definitions.extend(deferred_aliases)
        header = {'typescript': '// Generated; validate raw bytes before using these types.\nexport type JsonValue = null | boolean | number | string | ReadonlyArray<JsonValue> | { readonly [key: string]: JsonValue };\n',
                  'python': '# Generated; static wire models, not validation or authorization.\nfrom __future__ import annotations\nfrom typing import Any, Literal, NotRequired, TypedDict, TypeAlias\n\n',
                  'rust': '// Generated; catalog validation must precede deserialization.\npub type JsonValue = serde_json::Value;\n',
                  'go': '// Code generated by tools/generate.py; DO NOT EDIT.\npackage contracts\n\nimport "encoding/json"\n\n'}[language]
        path = {'typescript': 'generated/typescript/models.ts', 'python': 'generated/python/models.py', 'rust': 'generated/rust/src/models.rs', 'go': 'generated/go/models.go'}[language]
        data = (header + '\n'.join(definitions)).encode()
        workspace = Path(__file__).resolve().parents[3]
        if language == 'rust':
            data = subprocess.run([os.environ.get('RUSTFMT', 'rustfmt'), '--edition', '2024', '--emit', 'stdout'], input=data, capture_output=True, check=True).stdout
        elif language == 'go':
            data = subprocess.run([os.environ.get('GOFMT', 'gofmt')], input=data, capture_output=True, check=True).stdout
        outputs[path] = data
    return outputs


def rust_roundtrips(schemas):
    head = '// Generated catalog validation and model round-trips.\n'
    head += 'pub fn roundtrip(name: &str, value: &serde_json::Value) -> crate::Result<serde_json::Value> {\n    crate::validate(name, value)?;\n    let result = match name {\n'
    for name in sorted(schemas):
        head += f'        "{name}" => serde_json::to_value(serde_json::from_value::<crate::models::{title(name)}>(value.clone()).map_err(|_| crate::Error::Schema)?),\n'
    head += '        _ => return Err(crate::Error::Unsupported),\n    }.map_err(|_| crate::Error::Schema)?;\n    crate::validate(name, &result)?;\n    Ok(result)\n}\n'
    return subprocess.run([os.environ.get('RUSTFMT', 'rustfmt'), '--edition', '2024', '--emit', 'stdout'], input=head.encode(), capture_output=True, check=True).stdout


def constructors(schemas):
    ts = '// Generated typed raw constructors; no coercion or defaults.\nimport * as Models from "./models";\nimport { validate } from "../../runtime/typescript/validate";\nexport interface ModelMap {\n'
    ts += ''.join(f'  "{name}": Models.{title(name)};\n' for name in sorted(schemas))
    ts += '}\nexport function decode<K extends keyof ModelMap>(name: K, raw: Uint8Array): ModelMap[K] {\n  return validate(name, raw) as unknown as ModelMap[K];\n}\n'
    py = '# Generated typed validated raw constructors.\nfrom typing import overload, Literal, Any\nfrom .models import *\nfrom ...runtime.python.contracts import validate\n\n'
    py += ''.join(f'@overload\ndef decode(name: Literal["{name}"], raw: bytes) -> {title(name)}: ...\n' for name in sorted(schemas))
    py += 'def decode(name: str, raw: bytes) -> Any:\n    return validate(name, raw)\n'
    go = '// Code generated by tools/generate.py; DO NOT EDIT.\npackage contracts\nimport ("encoding/json"; "fmt"; runtime "veraxiv.local/contracts-conformance")\n'
    go += 'func Decode(name string, raw []byte) (any,error) {\n if _,e:=runtime.Validate(name,raw); e!=nil { return nil,e }; var model any\n switch name {\n'
    go += ''.join(f' case "{name}": model = new({title(name)})\n' for name in sorted(schemas))
    go += ' default: return nil,fmt.Errorf("Unsupported")\n }; if e:=json.Unmarshal(raw,model); e!=nil { return nil,fmt.Errorf("Schema") }; output,e:=json.Marshal(model); if e!=nil { return nil,fmt.Errorf("Schema") }; if _,e=runtime.Validate(name,output); e!=nil { return nil,e }; return model,nil\n}\n'
    go = subprocess.run([os.environ.get('GOFMT', 'gofmt')], input=go.encode(), capture_output=True, check=True).stdout
    return {'generated/typescript/decode.ts': ts.encode(), 'generated/python/decode.py': py.encode(), 'generated/go/decode.go': go}
