#!/usr/bin/env python3
"""Semantic equivalence helpers for the sentinel-lint form proof.

Input and output are JSON on stdin/stdout. The script intentionally uses real
format libraries where one exists. Dockerfiles have no small standalone
BuildKit Python parser, so the canonicalizer below follows the instruction,
continuation, comment, escape directive and heredoc rules in the BuildKit
Dockerfile reference.
"""
import sys, json, io, re, subprocess, tempfile, os

try:
    from ruamel.yaml import YAML as RYAML
except Exception:
    RYAML = None
try:
    import yaml as PYYAML
except Exception:
    PYYAML = None
try:
    import hcl2
except Exception:
    hcl2 = None
try:
    import json5
except Exception:
    json5 = None
try:
    from dotenv import dotenv_values
except Exception:
    dotenv_values = None
try:
    import tomllib
except Exception:
    tomllib = None


def scalar_key(value):
    if value is None:
        return ('null', None)
    if isinstance(value, bool):
        return ('bool', value)
    if isinstance(value, int) and not isinstance(value, bool):
        return ('int', value)
    if isinstance(value, float):
        return ('float', repr(value))
    if isinstance(value, str):
        return ('str', value)
    return (type(value).__name__, repr(value))


def canon(value, bool_strings=False):
    if isinstance(value, dict):
        items = []
        for key, item in value.items():
            items.append((repr(scalar_key(key)), canon(item, bool_strings)))
        return ('map', tuple(sorted(items)))
    if isinstance(value, (list, tuple)):
        return ('seq', tuple(canon(item, bool_strings) for item in value))
    if bool_strings and isinstance(value, str) and value in ('true', 'false'):
        return ('bool', value == 'true')
    return scalar_key(value)


def readable(canon_value):
    if isinstance(canon_value, tuple) and len(canon_value) == 2:
        kind, value = canon_value
        if kind in ('map', 'seq'):
            return (kind, [readable(x) if isinstance(x, tuple) else x for x in value])
        return (kind, value)
    return canon_value


def yaml_load_all(text):
    if RYAML is not None:
        reader = RYAML(typ='safe')
        reader.version = (1, 2)
        return list(reader.load_all(text))
    if PYYAML is not None:
        return list(PYYAML.safe_load_all(text))
    raise RuntimeError('no YAML library')



def expand_yaml_merges(value):
    if isinstance(value, list):
        return [expand_yaml_merges(item) for item in value]
    if not isinstance(value, dict):
        return value
    merged = {}
    merge_value = value.get('<<')
    if merge_value is not None:
        sources = merge_value if isinstance(merge_value, list) else [merge_value]
        for source in sources:
            source = expand_yaml_merges(source)
            if isinstance(source, dict):
                merged.update(source)
    for key, item in value.items():
        if key == '<<':
            continue
        merged[key] = expand_yaml_merges(item)
    return merged


def strip_compose_extensions(value):
    if isinstance(value, list):
        return [strip_compose_extensions(item) for item in value]
    if not isinstance(value, dict):
        return value
    return {
        key: strip_compose_extensions(item)
        for key, item in value.items()
        if not (isinstance(key, str) and key.startswith('x-'))
    }

def jsonable(value):
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, list):
        return [jsonable(item) for item in value]
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError('a mapping key is not a string')
            out[key] = jsonable(item)
        return out
    raise ValueError('unsupported scalar type ' + type(value).__name__)


def reverse_maps(value):
    if isinstance(value, list):
        return [reverse_maps(item) for item in reversed(value)] if False else [reverse_maps(item) for item in value]
    if isinstance(value, dict):
        return {key: reverse_maps(value[key]) for key in reversed(list(value.keys()))}
    return value


def yaml_dump(value):
    if RYAML is not None:
        writer = RYAML(typ='safe')
        writer.version = (1, 2)
        writer.default_flow_style = False
        stream = io.StringIO()
        writer.dump(value, stream)
        return stream.getvalue()
    if PYYAML is not None:
        return PYYAML.safe_dump(value, default_flow_style=False, sort_keys=False)
    raise RuntimeError('no YAML library')


def hcl_load(text):
    if hcl2 is None:
        raise RuntimeError('no HCL2 library')
    if hasattr(hcl2, 'loads'):
        return hcl2.loads(text)
    return hcl2.load(io.StringIO(text))


def jsonc_load(text):
    if json5 is not None:
        return json5.loads(text)
    # Fallback used only where the dependency is absent: enough for strict JSON.
    return json.loads(text)


def dotenv_load(text):
    if dotenv_values is None:
        raise RuntimeError('no dotenv library')
    return dict(dotenv_values(stream=io.StringIO(text), interpolate=False))



def npmrc_load(text):
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, 'user.npmrc')
        with open(path, 'w', encoding='utf-8', newline='') as output:
            output.write(text)
        run = subprocess.run(
            ['npm', 'config', 'list', '--json', '--userconfig', path],
            capture_output=True,
        )
        if run.returncode != 0:
            raise RuntimeError(run.stderr.decode('utf-8', 'replace').strip() or 'npm config list failed')
        data = json.loads(run.stdout.decode('utf-8'))
        data.pop('userconfig', None)
        return data


def pipreq_load(text):
    try:
        from pip._internal.req.req_file import preprocess, get_line_parser
    except Exception as error:
        raise RuntimeError('no pip requirements parser') from error
    parse_line = get_line_parser(None)
    parsed = []
    for _line_number, line in preprocess(text):
        args, opts = parse_line(line)
        values = []
        for key in sorted(opts.__dict__):
            value = opts.__dict__[key]
            if value is None or isinstance(value, (str, int, float, bool, list, tuple)):
                values.append((key, canon(value)))
            else:
                values.append((key, ('repr', repr(value))))
        parsed.append((args, tuple(values)))
    return tuple(parsed)

def docker_lines(text):
    return text.split('\n')


def docker_space_strip(line):
    return line.lstrip()


def docker_trim_continuation(line, escape):
    end = len(line)
    while end and line[end - 1] in ' \t':
        end -= 1
    if end == 0 or line[end - 1] != escape:
        return line, True
    if end >= 2 and line[end - 2] == escape:
        return line, True
    return line[:end - 1], False


def docker_canon(text):
    # BuildKit accepts CRLF and strips leading whitespace before instruction names.
    lines = [line[:-1] if line.endswith('\r') else line for line in docker_lines(text)]
    if lines and lines[0].startswith('\ufeff'):
        lines[0] = lines[0][1:]
    escape = '\\'
    directives_done = False
    directive_seen = set()
    instructions = []
    i = 0
    while i < len(lines):
        raw = lines[i]
        line = docker_space_strip(raw)
        if not directives_done:
            if line.startswith('#'):
                match = re.match(r'^#\s*([A-Za-z][A-Za-z0-9]*)\s*=\s*(.*?)\s*$', line)
                if match and match.group(1).lower() in ('syntax', 'check', 'escape') and match.group(1).lower() not in directive_seen:
                    directive_seen.add(match.group(1).lower())
                    if match.group(1).lower() == 'escape' and match.group(2) in ('\\', '`'):
                        escape = match.group(2)
                    i += 1
                    continue
            elif line:
                directives_done = True
        if not line or line.startswith('#'):
            i += 1
            continue
        logical, done = docker_trim_continuation(line, escape)
        i += 1
        while not done and i < len(lines):
            continuation = docker_space_strip(lines[i])
            i += 1
            if not continuation or continuation.startswith('#'):
                continue
            piece, done = docker_trim_continuation(continuation, escape)
            logical += piece
        match = re.match(r'^([A-Za-z]+)(?:\s+(.*))?$', logical.strip(), re.S)
        if not match:
            instructions.append(('BAD', logical.strip()))
            continue
        name = match.group(1).upper()
        rest = (match.group(2) or '').strip()
        heredocs = []
        if name in ('RUN', 'COPY', 'ADD', 'ONBUILD') and '<<' in rest:
            for word in rest.split():
                hm = re.match(r'^\d*<<(-?)(["\']?)([^\s<"\']+)\2$', word)
                if hm:
                    heredocs.append((hm.group(3), hm.group(1) == '-'))
            bodies = []
            for marker, strip_tabs in heredocs:
                body = []
                found = False
                while i < len(lines):
                    current = lines[i]
                    i += 1
                    compare = current.lstrip('\t') if strip_tabs else current
                    if compare == marker:
                        found = True
                        break
                    body.append(current.lstrip('\t') if strip_tabs else current)
                if not found:
                    bodies = None
                    break
                bodies.append('\n'.join(body))
            if bodies is not None:
                # For RUN, shell form and heredoc form feed the same script to the shell;
                # the final newline a heredoc always carries does not change that script.
                if name == 'RUN':
                    instructions.append(('RUN-EXEC', '\n'.join(bodies).rstrip('\n')))
                else:
                    instructions.append((name, re.sub(r'\s+', ' ', rest), tuple(bodies)))
                continue
        if name == 'RUN':
            instructions.append(('RUN-EXEC', rest.rstrip('\n')))
        else:
            instructions.append((name, rest))
    return instructions



def canonical(format_name, text, bool_strings=False, rule_id=''):
    if format_name == 'yaml':
        loaded = expand_yaml_merges(yaml_load_all(text))
        if rule_id.startswith('container/'):
            loaded = strip_compose_extensions(loaded)
        return canon(loaded)
    if format_name == 'hcl':
        return canon(hcl_load(text), bool_strings)
    if format_name == 'jsonc':
        return canon(jsonc_load(text))
    if format_name == 'json':
        return canon(json.loads(text))
    if format_name == 'dotenv':
        return canon(dotenv_load(text))
    if format_name == 'npmrc':
        return canon(npmrc_load(text))
    if format_name == 'pipreq':
        return pipreq_load(text)
    if format_name == 'toml':
        if tomllib is None:
            raise RuntimeError('no TOML library')
        return canon(tomllib.loads(text))
    if format_name == 'dockerfile':
        return docker_canon(text)
    raise ValueError('unknown format ' + format_name)


def transform(req):
    op = req['op']
    text = req['text']
    if op == 'yaml-flow-json':
        docs = yaml_load_all(text)
        if len(docs) != 1:
            raise ValueError('not exactly one YAML document')
        return json.dumps(jsonable(docs[0]), separators=(',', ':'), ensure_ascii=False) + '\n'
    if op == 'yaml-reverse-keys':
        docs = yaml_load_all(text)
        if len(docs) != 1:
            raise ValueError('not exactly one YAML document')
        return yaml_dump(reverse_maps(jsonable(docs[0])))
    raise ValueError('unknown transform ' + op)


def main():
    payload = json.load(sys.stdin)
    mode = payload.get('mode', 'validate')
    requests = payload.get('requests', [])
    answers = []
    if mode == 'transform':
        for req in requests:
            try:
                answers.append({'id': req['id'], 'ok': True, 'text': transform(req)})
            except Exception as error:
                answers.append({'id': req['id'], 'ok': False, 'error': str(error)})
    else:
        for req in requests:
            try:
                left = canonical(req['format'], req['original'], req.get('boolStrings', False), req.get('ruleId', ''))
                right = canonical(req['format'], req['variant'], req.get('boolStrings', False), req.get('ruleId', ''))
                answers.append({'id': req['id'], 'ok': True, 'same': left == right, 'proof': 'parser'})
            except Exception as error:
                if req['format'] == 'hcl' and '<<' not in req['original'] and '<<' not in req['variant']:
                    try:
                        # HCL defines LF and CR+LF as newline sequences. Quoted strings cannot
                        # contain a literal newline in these examples, so normalizing line endings
                        # before the real parser is a valid proof for this formatting-only pair.
                        normalized_left = canonical(req['format'], req['original'].replace('\r\n', '\n'), req.get('boolStrings', False), req.get('ruleId', ''))
                        normalized_right = canonical(req['format'], req['variant'].replace('\r\n', '\n'), req.get('boolStrings', False), req.get('ruleId', ''))
                        answers.append({'id': req['id'], 'ok': True, 'same': normalized_left == normalized_right, 'proof': 'parser-after-hcl-newline-normalization'})
                        continue
                    except Exception:
                        pass
                answers.append({'id': req['id'], 'ok': False, 'same': False, 'error': str(error)})
    json.dump({'answers': answers}, sys.stdout)


if __name__ == '__main__':
    main()
