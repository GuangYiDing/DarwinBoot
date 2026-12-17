#!/usr/bin/env python3
"""Compile the production device tree parser and PlaceImage, and check window properties and 16 KiB alignment."""
import ctypes
from pathlib import Path
import re
import struct
import subprocess
import tempfile

driver = Path(__file__).resolve().parents[1] / 'DarwinBootPkg/Driver'
source = (driver / 'DarwinBoot.c').read_text()
parser = source[source.index('STATIC\nBOOLEAN\nAdtNode ('):source.index('STATIC\nBOOLEAN\nValidTrustCaches')]
place_image = source[source.index('STATIC\nVOID\nPlaceImage ('):source.index('// The table for free memory outside the window')]
preamble = '''
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "WindowSize.h"
#define DARWIN_INPUT_COUNT 2
#define DARWIN_INPUT_RECORD_SIZE 32
#define SIZE_16KB 0x4000ULL
#define EFI_PAGE_SIZE 0x1000ULL
typedef uint8_t UINT8; typedef uint32_t UINT32; typedef uint64_t UINT64;
typedef size_t UINTN; typedef int BOOLEAN; typedef char CHAR8;
#define STATIC static
#define CONST const
#define VOID void
#define TRUE 1
#define FALSE 0
#define MAX_UINTN SIZE_MAX
#define ALIGN_VALUE(a,b) (((a)+(b)-1)&~((b)-1))
#define AsciiStrCmp strcmp
#define CompareMem memcmp
static const void *ScanMem8(const void *p, size_t n, int v) { return memchr(p, v, n); }
static BOOLEAN IsZeroBuffer(const void *p, size_t n) { const UINT8 *b = p; while (n--) { if (*b++) return FALSE; } return TRUE; }
static UINT32 U32(const void *p) { UINT32 v; memcpy(&v, p, 4); return v; }
static UINT64 U64(const void *p) { UINT64 v; memcpy(&v, p, 8); return v; }
typedef struct { UINT64 Base; UINT64 End; } KERNEL;
typedef struct { UINT64 Args; UINT64 Tree; UINT64 Ramdisk; UINT64 TrustCache; UINT64 Addon; UINT64 Policy; UINT64 Used; } LAYOUT;
'''
entry = '''
int parse(const UINT8 *tree, UINTN size, UINT64 *window, UINTN *excluded, UINTN *capacity, UINTN *inputs, UINT64 *floor) {
  UINTN at = 0, ramdisk = MAX_UINTN, trust = MAX_UINTN, addon = MAX_UINTN, policy = MAX_UINTN;
  BOOLEAN packed = FALSE;
  *window = 0; *floor = 0; *excluded = MAX_UINTN; *capacity = 0; *inputs = MAX_UINTN;
  return AdtNode(tree, size, &at, 0, 3, &ramdisk, &trust, &addon, &policy, window, floor, &packed, excluded, capacity, inputs) &&
         at == size && AdtWindowConsistent(*floor, *excluded);
}
void layout_test(UINT64 address, UINT64 kernel_span, UINTN tree_size, UINTN ramdisk_bytes,
                 UINTN trust_size, UINTN addon_size, UINTN policy_size, UINT64 out[7]) {
  KERNEL k = { 0x100000ULL, 0x100000ULL + kernel_span };
  LAYOUT l;
  PlaceImage(address, &k, tree_size, ramdisk_bytes, trust_size, addon_size, policy_size, &l);
  out[0] = l.Args; out[1] = l.Tree; out[2] = l.Ramdisk; out[3] = l.TrustCache;
  out[4] = l.Addon; out[5] = l.Policy; out[6] = l.Used;
}
'''


def node(name, properties=(), children=()):
    props = [('name', name.encode() + b'\0'), *properties]
    data = struct.pack('<II', len(props), len(children))
    for key, value in props:
        data += struct.pack('<32sI', key.encode(), len(value)) + value + bytes(-len(value) % 4)
    return data + b''.join(children)


with tempfile.TemporaryDirectory(prefix='darwinboot-adt-') as temporary:
    work = Path(temporary)
    (work / 'parser.c').write_text(preamble + parser + place_image + entry)
    subprocess.run(['clang', '-Wall', '-Wextra', '-Werror', '-fsanitize=undefined', '-fno-sanitize-recover=all', '-shared', '-fPIC',
                    '-I', str(driver), str(work / 'parser.c'), '-o', str(work / 'parser.dylib')], check=True)
    lib = ctypes.CDLL(str(work / 'parser.dylib'))
    lib.parse.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_uint64),
                          ctypes.POINTER(ctypes.c_size_t), ctypes.POINTER(ctypes.c_size_t), ctypes.POINTER(ctypes.c_size_t),
                          ctypes.POINTER(ctypes.c_uint64)]
    lib.layout_test.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_size_t, ctypes.c_size_t,
                                ctypes.c_size_t, ctypes.c_size_t, ctypes.c_size_t, ctypes.POINTER(ctypes.c_uint64)]

    def parse_all(tree):
        """(accepted, window size, offset of the excluded table, its capacity, offset of the input records, window floor)"""
        window, excluded, capacity, inputs = ctypes.c_uint64(), ctypes.c_size_t(), ctypes.c_size_t(), ctypes.c_size_t()
        floor = ctypes.c_uint64()
        ok = lib.parse(tree, len(tree), ctypes.byref(window), ctypes.byref(excluded), ctypes.byref(capacity), ctypes.byref(inputs),
                       ctypes.byref(floor))
        return bool(ok), window.value, excluded.value, capacity.value, inputs.value, floor.value

    def parse(tree):
        return parse_all(tree)[:4]

    none = ctypes.c_size_t(-1).value
    size = ('darwinboot-memory-size', struct.pack('<Q', 0x180000000))

    def chosen(*properties):
        return node('device-tree', children=[node('chosen', properties, [node('memory-map')])])

    # A tree without the table keeps the single-run window.
    assert parse(chosen(size)) == (True, 0x180000000, none, 0)
    assert parse(chosen()) == (True, 0, none, 0)
    for slots in (1, 2, 64, 300):
        tree = chosen(size, ('darwinboot-memory-excluded', bytes(16 * slots)))
        ok, window, offset, capacity = parse(tree)
        assert (ok, window, capacity) == (True, 0x180000000, slots)
        # The offset is where the loader writes: the property's value, inside the tree.
        assert tree[offset - 36:offset - 36 + 27] == b'darwinboot-memory-excluded\0'
        assert struct.unpack_from('<I', tree, offset - 4)[0] == 16 * slots and offset + 16 * slots <= len(tree)
    # The table works without a size request (the default window), in either property order.
    assert parse(chosen(('darwinboot-memory-excluded', bytes(32))))[::3] == (True, 2)
    assert parse(chosen(('darwinboot-memory-excluded', bytes(32)), size))[::3] == (True, 2)
    refused = {
        'no pair': bytes(0), 'half a pair': bytes(8), 'a pair and a half': bytes(24), 'odd length': bytes(17),
        'stale contents': bytes(16) + struct.pack('<QQ', 0x8BB300000, 0x4D00000),
        'stale last byte': bytes(31) + b'\x01',
    }
    for name, value in refused.items():
        assert not parse(chosen(size, ('darwinboot-memory-excluded', value)))[0], name
    table = ('darwinboot-memory-excluded', bytes(32))
    assert not parse(chosen(size, table, table))[0], 'duplicate'
    assert not parse(node('device-tree', [table], [node('chosen', [size])]))[0], 'table in the root node'
    assert not parse(node('device-tree', children=[node('chosen', [size], [node('memory-map', [table])])]))[0], 'table in memory-map'
    assert not parse(node('device-tree', children=[node('chosen', [size, table]), node('chosen', [table])]))[0], 'second chosen node'

    # The record of the loader's inputs: two empty 32-byte records in /chosen, with or without the table.
    record = ('darwinboot-loader-inputs', bytes(64))
    assert parse_all(chosen(size))[4] == none
    for tree in (chosen(record), chosen(size, table, record), chosen(record, size, table)):
        ok, _, _, _, offset, _ = parse_all(tree)
        assert ok and tree[offset - 36:offset - 36 + 25] == b'darwinboot-loader-inputs\0'
        assert struct.unpack_from('<I', tree, offset - 4)[0] == 64 and offset + 64 <= len(tree)
    assert parse_all(chosen(size, table, record))[:4] == parse(chosen(size, table)), 'the record changes no other result'
    refused_records = {
        'one record': bytes(32), 'three records': bytes(96), 'empty': bytes(0), 'odd length': bytes(63),
        'stale contents': bytes(8) + struct.pack('<Q', 0xC800000) + bytes(48), 'stale last byte': bytes(63) + b'\x01',
    }
    for name, value in refused_records.items():
        assert not parse_all(chosen(size, ('darwinboot-loader-inputs', value)))[0], name
    assert not parse_all(chosen(size, record, record))[0], 'duplicate record'
    assert not parse_all(node('device-tree', [record], [node('chosen', [size])]))[0], 'record in the root node'
    assert not parse_all(node('device-tree', children=[node('chosen', [size], [node('memory-map', [record])])]))[0], 'record in memory-map'

    # The floor of the window: one 64-bit value in /chosen. 0 is no floor; any other value needs the table, since the
    # single-run window has no floor.
    floor = ('darwinboot-memory-floor', struct.pack('<Q', 0x980000000))
    assert parse_all(chosen(size, table))[5] == 0
    assert parse_all(chosen(size, table, floor)) == parse_all(chosen(size, table))[:5] + (0x980000000,)
    for tree in (chosen(floor, size, table), chosen(table, floor, size)):
        ok, window, offset, capacity, inputs, value = parse_all(tree)
        assert (ok, window, capacity, inputs, value) == (True, 0x180000000, 2, none, 0x980000000)
        assert tree[offset - 36:offset - 36 + 27] == b'darwinboot-memory-excluded\0', 'the table is found behind or in front of the floor'
    zero = ('darwinboot-memory-floor', bytes(8))
    assert parse_all(chosen(size, table, zero))[::5] == (True, 0)
    assert parse_all(chosen(size, zero))[::5] == (True, 0), 'no floor needs no table'
    # A floor inside a 2 MiB block is passed on as it is: the window selection aligns the start.
    assert parse_all(chosen(size, table, ('darwinboot-memory-floor', struct.pack('<Q', 0x980001000))))[::5] == (True, 0x980001000)
    refused_floors = {'empty': bytes(0), 'half a value': bytes(4), 'a value and a half': bytes(12),
                      'two values': struct.pack('<QQ', 0x980000000, 0)}
    for name, value in refused_floors.items():
        assert not parse_all(chosen(size, table, ('darwinboot-memory-floor', value)))[0], name
    assert not parse_all(chosen(size, table, floor, floor))[0], 'duplicate floor'
    assert not parse_all(chosen(size, table, zero, zero))[0], 'duplicate empty floor'
    assert not parse_all(node('device-tree', [floor], [node('chosen', [size, table])]))[0], 'floor in the root node'
    assert not parse_all(node('device-tree', children=[node('chosen', [size, table], [node('memory-map', [floor])])]))[0], 'floor in memory-map'
    assert not parse_all(node('device-tree', children=[node('chosen', [size, table, floor]), node('chosen', [floor])]))[0], 'second chosen node'
    assert not parse_all(chosen(size, floor))[0], 'a floor without the table'

    # Verify 16 KiB alignment of PlaceImage outputs for arbitrary unaligned input sizes.
    out = (ctypes.c_uint64 * 7)()
    for addr in (0x880004000, 0x980004000):
        for span, t_sz, r_sz, tc_sz, a_sz, p_sz in (
            (0x123456, 0x1001, 0x1000, 0x100, 0x200, 0x300),
            (0x400000, 0x3FFF, 0x4000, 0x4001, 0, 0),
            (0x10000, 0x800, 0, 0, 0x5000, 0x1234),
        ):
            lib.layout_test(addr, span, t_sz, r_sz, tc_sz, a_sz, p_sz, out)
            args_a, tree_a, ram_a, tc_a, addon_a, pol_a, used = list(out)
            for label, val in (('Args', args_a), ('Tree', tree_a), ('Ramdisk', ram_a),
                               ('TrustCache', tc_a), ('Addon', addon_a), ('Policy', pol_a),
                               ('End', addr + used)):
                assert val % 0x4000 == 0, f'{label} not 16 KiB aligned: {hex(val)}'
            assert tree_a - args_a >= 0x4000
            assert ram_a >= tree_a + t_sz
            assert tc_a >= ram_a + r_sz
            assert addon_a >= tc_a + tc_sz
            assert pol_a >= addon_a + a_sz
            assert addr + used >= pol_a + p_sz

    # Verify Boot wiring: floor consistency check, floor passed to AllocateSpan, 16 KiB alignment for
    # RamdiskBytes and HeadSize, and TGran16 logging.
    def body(name):
        start = source.index(f'\n{name} (')
        return source[start:source.index('\n}\n', start)]

    boot, span = body('Boot'), body('AllocateSpan')
    consistent = 'if (!AdtWindowConsistent (WindowFloor, ExcludedOffset)) { Status = EFI_COMPROMISED_DATA; goto Fail; }'
    assert boot.count(consistent) == 1, 'Boot refuses a floor without the table'
    assert boot.index('if (!AdtNode (Tree, TreeSize,') < boot.index(consistent) < boot.index('AllocateWindow ('), 'right after the parse'
    alloc_calls = re.findall(r'AllocateSpan \(([^;]*)\);', boot)
    assert len(alloc_calls) >= 1 and all(
        '&Kernel, WindowSize, WindowFloor, HeadSize, &Address' in call for call in alloc_calls
    ), f'Boot passes WindowFloor to every AllocateSpan call: {alloc_calls}'
    selection = re.findall(r'DarwinWindowStart \(([^;]*)\);', span)
    assert len(selection) == 1 and [argument.strip() for argument in selection[0].split(',')][7] == 'WindowFloor', \
        'AllocateSpan selects the window with the floor'
    assert 'ALIGN_VALUE (KeepPacked ? Request->RamdiskSize : RamdiskExpandedSize, SIZE_16KB)' in boot
    assert 'ALIGN_VALUE (Layout.Used + DARWIN_WINDOW_RESERVE (WindowSize), SIZE_16KB)' in boot
    assert 'TGran16' in boot and '(Mmfr0 >> 20) & 0xF' in boot
    print(f'PASS: window size, floor, excluded-range table, loader input record, 16 KiB layout alignment, '
          f'{len(refused) + 4 + len(refused_records) + 3 + len(refused_floors) + 6} refusal cases, the floor through Boot')
