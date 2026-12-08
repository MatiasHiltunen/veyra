"""Independent source evaluator for the finite R5 language; no native imports."""
import re


class SourceError(ValueError):
    pass


def parse_source(source):
    if type(source) is not str:
        raise SourceError('source must be str')
    if len(source.encode('utf-8')) > 1048576:
        raise SourceError('source byte budget exceeded')
    # Physical source lines end only at LF, matching the language rather than
    # str.splitlines' broader Unicode separator policy. Preserve line lengths.
    parts = source.split('\n')
    lines = [part + '\n' for part in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    if len(lines) > 16384 or any(len(line) > 16384 for line in lines):
        raise SourceError('source line budget exceeded')
    rows = [line.partition('#')[0].split() for line in lines]
    rows = [row for row in rows if row]
    fixed = {0:['veyra-boot-spike','1'], 1:['platform','a53-qemu-9.2-pre-mmu'],
             6:['fn','main'], 8:['checked_add'], 9:['return'], 10:['end']}
    if len(rows) != 11 or any(rows[i] != value for i,value in fixed.items()):
        raise SourceError('source structure differs from the closed language')
    if (len(rows[2]) != 3 or rows[2][0] != 'inputs'
            or len(rows[3]) != 2 or rows[3][0] != 'stack_extent'
            or len(rows[4]) != 2 or rows[4][0] != 'probe'
            or len(rows[5]) != 5 or rows[5][:4] != ['declare','main','bank0','ceiling']
            or len(rows[7]) != 3 or rows[7][:2] != ['local','scratch']):
        raise SourceError('invalid declaration')
    def number(word, high):
        if not re.fullmatch(r'(?:0[xX][0-9a-fA-F]+|[0-9]+)',word,flags=re.ASCII):
            raise SourceError('invalid unsigned literal')
        try: value = int(word,16 if word.lower().startswith('0x') else 10)
        except ValueError: raise SourceError('literal exceeds parser budget') from None
        if value > high: raise SourceError('literal outside domain')
        return value
    result = dict(left=number(rows[2][1],2**64-1),right=number(rows[2][2],2**64-1),
                  stack_extent=number(rows[3][1],15872),probe=rows[4][1],
                  B=number(rows[5][4],1048576),scratch=number(rows[7][2],1024))
    if (result['probe'] not in ('none','sync_before_stack')
            or any(result[k] % 16 for k in ('stack_extent','B','scratch'))
            or result['B'] < 16 + result['scratch']):
        raise SourceError('invalid profile bound')
    return result


def evaluate(source):
    p = parse_source(source)
    frame = 16 + p['scratch']
    total = p['left'] + p['right']
    if p['probe'] == 'sync_before_stack':
        status, value, code = 'exception', None, 4
    elif p['stack_extent'] < frame:
        status, value, code = 'stack_abort', None, 2
    elif total >= 2**64:
        status, value, code = 'overflow', 0, 1
    else:
        status, value, code = 'ok', total, 0
    return dict(status=status,result=value,exit_code=code,F=frame,
                initial_sp=0x40300200+p['stack_extent'],interface=p)
