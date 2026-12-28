#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build libNativeLegacyDisplay.late.a (GopFramebuffer + AppleKeyStoreState [+ SoftwareAES])
for TB-J716F on arm64e iPadOS 27.0.1 (24A446) and macOS 27.3 (26C5035r).

Uses the reviewed BSD-2-Clause-Patent ABI fixtures (legacy-display-24A446.json,
legacy-display-26C5035r.json, software-aes-26C5035r.json from UniXNU/UniXNU-sheng),
verifies every arm64e PAC vtable diversity and SipHash-2-4 string discriminator,
stages SM8250 DPU 6.0 scanout constants into a copy of unmodified upstream
GopFramebuffer/NativeLegacyDisplay.cpp, and emits strong fallbacks for optional
weak_import hooks so static arm64e kernel links stay free of chained-fixup imports
rejected by XnuPrelink.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent
OUT = ROOT / 'build/native-legacy-display'

DPU_CONST_ANCHOR = (
    'static constexpr uint32_t kVig[2]={0x4000,0x6000},'
    'kCtlFlush=0x15018,kBootIova=0xb8000000U,kBootStride=0x2fa0;'
)
DPU_CONST_SM8250 = (
    'static constexpr uint32_t kVig[2]={0x4000,0x6000},'
    'kCtlFlush=0x1018,kBootIova=0x9c000000U,kBootStride=0x2800;'
)
DPU_RANGE_ANCHOR = 'IODeviceMemory *memory=IODeviceMemory::withRange(0xae01000,0x8f000);'
DPU_RANGE_SM8250 = 'IODeviceMemory *memory=IODeviceMemory::withRange(0xae01000,0x84000);'

DEFAULT_PROTOTYPES = {
    'isMainDisplay': 'bool isMainDisplay()',
    'getDotPitch': 'IOReturn getDotPitch(uint32_t *)',
    'supportedFrameInfo': 'IOReturn supportedFrameInfo(uint32_t,uint32_t *,char *,uint32_t *)=0',
    'getDisplayDimensions': 'void getDisplayDimensions(uint32_t *,uint32_t *)',
    'startHardware': 'bool startHardware()',
    'kickSwapQueue': 'void kickSwapQueue()',
    'completeCurrentSwap': 'void completeCurrentSwap()',
    'validateSwap': 'bool validateSwap(const OriginalLegacySwapRequest *)',
    'getRefreshAttributes': 'bool getRefreshAttributes(uint64_t *,bool)',
    'collectCompletionReports': 'IOReturn collectCompletionReports(uint32_t,void *,uint32_t *,uint32_t)=0',
    'applyStateRequest': 'int applyStateRequest(OriginalLegacyStateRequest *,bool)',
    'cancelSwapsAfterTimeout': 'bool cancelSwapsAfterTimeout()',
    'create_default_fb_surface': 'void create_default_fb_surface()',
    'protectionBits': 'uint64_t protectionBits()',
}


def require(cond: bool, why: str) -> None:
    if not cond:
        raise SystemExit(f'build-j716f-display-keystore-27: {why}')


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(cmd: list[str | Path], cwd: Path | None = None) -> str:
    proc = subprocess.run(
        [str(x) for x in cmd],
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=300,
    )
    if proc.returncode != 0:
        raise SystemExit(
            f'command failed ({proc.returncode}): {" ".join(str(x) for x in cmd)}\n'
            f'{proc.stdout[-5000:]}'
        )
    return proc.stdout


def discriminator(name: str) -> int:
    """clang ptrauth_string_discriminator: SipHash-2-4 with fixed Apple key, mod 0xffff + 1."""
    mask = (1 << 64) - 1

    def rotl(x: int, b: int) -> int:
        return ((x << b) | (x >> (64 - b))) & mask

    key = bytes([
        0xb5, 0xd4, 0xc9, 0xeb, 0x79, 0x10, 0x4a, 0x79,
        0x6f, 0xec, 0x8b, 0x1b, 0x42, 0x87, 0x81, 0xd4,
    ])
    k0, k1 = struct.unpack('<2Q', key)
    v = [
        0x736f6d6570736575 ^ k0,
        0x646f72616e646f6d ^ k1,
        0x6c7967656e657261 ^ k0,
        0x7465646279746573 ^ k1,
    ]

    def rounds(n: int) -> None:
        for _ in range(n):
            v[0] = (v[0] + v[1]) & mask
            v[1] = rotl(v[1], 13) ^ v[0]
            v[0] = rotl(v[0], 32)
            v[2] = (v[2] + v[3]) & mask
            v[3] = rotl(v[3], 16) ^ v[2]
            v[0] = (v[0] + v[3]) & mask
            v[3] = rotl(v[3], 21) ^ v[0]
            v[2] = (v[2] + v[1]) & mask
            v[1] = rotl(v[1], 17) ^ v[2]
            v[2] = rotl(v[2], 32)

    data = name.encode('utf-8')
    full = len(data) & ~7
    for i in range(0, full, 8):
        m = struct.unpack_from('<Q', data, i)[0]
        v[3] ^= m
        rounds(2)
        v[0] ^= m
    b = (len(data) << 56) & mask
    for i, c in enumerate(data[full:]):
        b |= c << (8 * i)
    v[3] ^= b
    rounds(2)
    v[0] ^= b
    v[2] ^= 0xff
    rounds(4)
    return (v[0] ^ v[1] ^ v[2] ^ v[3]) % 0xffff + 1


def generate_legacy_abi_header(abi: dict, abi_name: str, is_macos: bool) -> tuple[str, list[tuple[int, int]], set[int], int]:
    """Validate ABI fixture diversities and render OriginalLegacyFramebufferABI.h."""
    base_slots = abi.get('base_slots', 168)
    slots = [(int(t, 16), int(d, 16)) for t, d in abi['slots']]
    D = abi['display']
    R = abi['request']
    N = abi.get('notify', {})
    prototypes = abi.get('prototypes', DEFAULT_PROTOTYPES)
    by_slot = {slot: name for name, slot in abi['methods'].items()}
    pure_target = int(abi['pure_target'], 16) if 'pure_target' in abi else slots[214][0]
    pure = {i for i, (t, _) in enumerate(slots) if t == pure_target}

    renames: list[str] = []
    for base, (name, suffix) in abi['names'].items():
        mangled = f'_ZN25IOMobileFramebufferLegacy{len(name)}{name}{suffix}'
        slot = abi['methods'].get(base)
        if slot is None:
            require(base.startswith('opaque'), f'unexpected rename key {base!r} in {abi_name}')
            slot = int(base[len('opaque'):])
        require(
            discriminator(mangled) == slots[slot][1],
            f'{abi_name}: reviewed name {name} discriminator {discriminator(mangled):#x} != slot {slot} ({slots[slot][1]:#x})',
        )
        renames.append(f'#define {base} {name}\n')

    leaves = ' '.join(f'LEAF({i})' for i in abi['leaves'])
    macos_constants = (
        '#define NATIVE_LEGACY_MACOS 1\n'
        f"static constexpr unsigned kLegacyCurrentSwap={D['current']};\n"
        f"static constexpr unsigned kRequestDropReasons={R.get('drop_reasons', 0)},"
        f"kRequestSwapInfoA={R.get('swap_info_a', 0)},kRequestSwapInfoB={R.get('swap_info_b', 0)};\n"
        f"static constexpr unsigned kLegacySwapInfoTime={D.get('swap_info_time', 0)},"
        f"kLegacySwapInfoHeld={D.get('swap_info_held', 0)};\n"
        f"static constexpr unsigned kNotifyAsyncReference={N.get('async_reference', 0)},"
        f"kNotifyMask={N.get('mask', 0)},kNotifyLastTime={N.get('last_time', 0)};\n"
    ) if is_macos else ''
    protection_define = '#define NATIVE_LEGACY_PROTECTION_BITS 1\n' if 'protectionBits' in abi['methods'] else ''

    header = f'''// SPDX-License-Identifier: BSD-2-Clause-Patent
// Generated from {abi_name} for TB-J716F (arm64e, 4 KiB pages).
// Each original slot is declared under a reviewed name whose ptrauth string discriminator
// matches the original fileset diversity.
#pragma once
#include <IOKit/IOService.h>
#include <libkern/libkern.h>
extern "C" OSObject *native_legacy_default_surface_create(OSObject *,uint32_t,uint32_t);
struct OriginalLegacySwapRequest;
struct OriginalLegacyStateRequest {{uint32_t skipRequested,requested,skipPowered,powered;uint8_t changed;uint8_t pad[11];}};
static constexpr unsigned kLegacyVsyncClients={D['vsync_clients']};
static constexpr unsigned kRequestRect0={R['rect0']},kRequestRect1={R['rect1']},kRequestMasks={R['masks']},kRequestOptions={R['options']},kRequestDims={R['dims']},kRequestSurfaces={R['surfaces']},kRequestNext={R['next']};
#define NATIVE_LEGACY_LEAVES(LEAF) {leaves}
#define NATIVE_LEGACY_DEFAULT_SURFACE 1
#define NATIVE_LEGACY_CANCEL_SWAPS 1
{protection_define}{macos_constants}static constexpr unsigned kLegacyDefaultSurface={D['default_surface']};
{''.join(renames)}class IOMobileFramebufferLegacy : public IOService {{
 OSDeclareAbstractStructors(IOMobileFramebufferLegacy)
 unsigned char originalPrivate[{abi['instance_size']}-sizeof(IOService)];
public:
 bool installDefaultSurface(uint32_t width,uint32_t height) {{
  auto self=reinterpret_cast<unsigned char *>(this);
  OSObject *root=nullptr,*surface=nullptr;
  memcpy(&surface,self+kLegacyDefaultSurface,sizeof(surface));
  if(surface)return true;
  memcpy(&root,self+{D['surface_root']},sizeof(root));
  if(!root)return false;
  surface=native_legacy_default_surface_create(root,width,height);
  if(!surface)return false;
  memcpy(self+kLegacyDefaultSurface,&surface,sizeof(surface));
  return true;
 }}
 void installBootDimensions(uint32_t width,uint32_t height) {{
  memcpy(reinterpret_cast<unsigned char *>(this)+{D['width']},&width,4);
  memcpy(reinterpret_cast<unsigned char *>(this)+{D['height']},&height,4);
 }}
 const OriginalLegacySwapRequest *pendingSwapRequest() const {{
  const OriginalLegacySwapRequest *request=nullptr;
  memcpy(&request,reinterpret_cast<const unsigned char *>(this)+{D['head']},sizeof(request));
  return request;
 }}
 const OriginalLegacySwapRequest *queuedAfter(const OriginalLegacySwapRequest *request) const {{
  if(!request)return nullptr;
  const OriginalLegacySwapRequest *next=nullptr;
  memcpy(&next,reinterpret_cast<const unsigned char *>(request)+kRequestNext,sizeof(next));
  return next;
 }}
 bool activateOnlyPendingSwap(const OriginalLegacySwapRequest *request) {{
  auto self=reinterpret_cast<unsigned char *>(this);
  auto bytes=reinterpret_cast<const unsigned char *>(request);
  const void *current=nullptr,*head=nullptr,*tail=nullptr,*next=nullptr,*previous=nullptr;
  memcpy(&current,self+{D['current']},8);
  memcpy(&head,self+{D['head']},8);
  memcpy(&tail,self+{D['tail']},8);
  if(!request || current || head!=request)return false;
  memcpy(&next,bytes+{R['next']},8);
  memcpy(&previous,bytes+{R['prev']},8);
  if(previous!=self+{D['head']})return false;
  if(next) {{
   const void *link=self+{D['head']};
   memcpy(const_cast<unsigned char *>(reinterpret_cast<const unsigned char *>(next))+{R['prev']},&link,8);
  }} else if(tail!=bytes+{R['next']})return false;
  memcpy(self+{D['current']},&request,8);
  if(next) {{
   memcpy(self+{D['head']},&next,8);
  }} else {{
   const void *empty=nullptr,*emptyTail=self+{D['head']};
   memcpy(self+{D['head']},&empty,8);
   memcpy(self+{D['tail']},&emptyTail,8);
  }}
  return true;
 }}
 void free() override;
 bool init(OSDictionary *properties=nullptr) override;
 IOReturn setProperties(OSObject *) override;
 void systemWillShutdown(IOOptionBits) override;
 IOService *probe(IOService *,SInt32 *) override;
 bool start(IOService *) override;
 void stop(IOService *) override;
 IOWorkLoop *getWorkLoop() const override;
 IOReturn newUserClient(task_t,void *,UInt32,IOUserClient **) override;
 IOReturn setPowerState(unsigned long,IOService *) override;
'''
    for i in range(base_slots, len(slots)):
        if i in by_slot:
            header += f' virtual {prototypes[by_slot[i]]};\n'
        elif i in pure:
            header += f' virtual __attribute__((noreturn)) void opaque{i}()=0;\n'
        else:
            header += f' virtual __attribute__((deprecated("Unclassified ABI: never call from source"))) void opaque{i}();\n'
    header += f'}};\nstatic_assert(sizeof(IOMobileFramebufferLegacy)=={abi["instance_size"]},"Actual original instance extent");\n'
    return header, slots, pure, base_slots


def macho_arm64e(data: bytes) -> dict:
    """Parse load commands, segments, and sections of an arm64e relocatable object."""
    magic, cpu, _, _, count = struct.unpack_from('<5I', data)
    require(magic == 0xfeedfacf and cpu == 0x100000c, 'expected arm64/arm64e Mach-O object')
    commands, segments, offset = [], [], 32
    for _ in range(count):
        command, size = struct.unpack_from('<2I', data, offset)
        commands.append((command, offset, size))
        if command == 0x19:
            nsects = struct.unpack_from('<I', data, offset + 64)[0]
            sections = []
            for i in range(nsects):
                at = offset + 72 + 80 * i
                va, length, fileoff = struct.unpack_from('<QQI', data, at + 32)
                sections.append({
                    'name': data[at:at + 16].rstrip(b'\0').decode(),
                    'va': va,
                    'size': length,
                    'fileoff': fileoff,
                    'command_offset': at,
                })
            segments.append({'sections': sections})
        offset += size
    return {'commands': commands, 'segments': segments}


def text_bytes(path: Path) -> bytes:
    data = path.read_bytes()
    info = macho_arm64e(data)
    sec = next(s for g in info['segments'] for s in g['sections'] if s['name'] == '__text')
    return data[sec['fileoff']:sec['fileoff'] + sec['size']]


def object_symbols(data: bytes) -> list[tuple[str, int, int]]:
    commands = macho_arm64e(data)['commands']
    st = next(p for c, p, _ in commands if c == 2)
    sy, count, strings, _ = struct.unpack_from('<4I', data, st + 8)
    found: list[tuple[str, int, int]] = []
    for i in range(count):
        ix, kind, _, _, va = struct.unpack_from('<IBBHQ', data, sy + i * 16)
        found.append((data[strings + ix:data.index(b'\0', strings + ix)].decode(), va, kind))
    return found


def object_vtable(data: bytes, found: list[tuple[str, int, int]], name: str, count: int) -> list[tuple[str, int] | None]:
    """Return [(symbol, signed_word)] for the first count entries of vtable name."""
    va = next(v for n, v, _ in found if n == name)
    entries: dict[int, tuple[str, int]] = {}
    for segment in macho_arm64e(data)['segments']:
        for sec in segment['sections']:
            if sec['va'] <= va < sec['va'] + sec['size']:
                ro, rc = struct.unpack_from('<2I', data, sec['command_offset'] + 56)
                for i in range(rc):
                    offset, bits = struct.unpack_from('<2I', data, ro + i * 8)
                    # extern=1, length=8 (3), type=11 (ARM64_RELOC_AUTHENTICATED_POINTER)
                    if (bits >> 27) & 1 and ((bits >> 25) & 3) == 3 and (bits >> 28) == 11:
                        entries[sec['va'] + offset] = (
                            found[bits & 0xffffff][0],
                            struct.unpack_from('<Q', data, sec['fileoff'] + offset)[0],
                        )
    return [entries.get(va + 16 + i * 8) for i in range(count)]


def find_llvm_tool(name: str) -> Path:
    found = shutil.which(name)
    if found:
        return Path(found)
    for directory in (
        Path('/opt/homebrew/opt/llvm/bin'),
        Path('/usr/local/opt/llvm/bin'),
    ):
        cand = directory / name
        if cand.is_file():
            return cand
    try:
        prefix = run(['brew', '--prefix', 'llvm']).strip()
        cand = Path(prefix) / 'bin' / name
        if cand.is_file():
            return cand
    except SystemExit:
        pass
    raise SystemExit(f'build-j716f-display-keystore-27: missing LLVM tool {name}')


def build_cxx_cmd(record: dict, src: Path, dst: Path, extra: list[str], allow_warnings: bool = False) -> list[str]:
    cmd: list[str] = []
    args = record['arguments']
    i = 0
    replaced = False
    while i < len(args):
        value = args[i]
        if value == record['file']:
            cmd.append(str(src))
            replaced = True
        elif value == '-o':
            cmd.extend(['-o', str(dst)])
            i += 1
        elif value in ('-MF', '-MT', '-MQ', '-MJ'):
            i += 1
        elif value == '-Xclang' and i + 1 < len(args) and args[i + 1].startswith('-W'):
            i += 1
        elif value.startswith('-W'):
            pass
        else:
            cmd.append(value)
        i += 1
    require(replaced, f'compile record input {record["file"]} not found')
    cmd.extend([
        '-Os',
        '-Wall',
        '-Wextra',
        '-Wno-unused-parameter',
        '-Wno-unnecessary-virtual-specifier',
        '-Wno-c99-designator',
        '-Wno-reorder-init-list',
        '-Wno-deprecated-enum-enum-conversion',
        '-Wno-deprecated-anon-enum-enum-conversion',
        '-Wno-deprecated-volatile',
        '-Wno-unknown-warning-option',
        '-Wno-missing-designated-field-initializers',
        '-Wno-unused-but-set-global',
        '-I', str(ROOT / '.cache/xnu-work/osfmk'),
    ])
    if not allow_warnings:
        cmd.append('-Werror')
    cmd.extend(extra)
    return cmd


def stage_late_object(objcopy: Path, src_obj: Path, dst_late: Path, source_filename: str) -> None:
    sym = f'__GLOBAL__sub_I_{source_filename}'
    run([
        objcopy,
        '--remove-section=__DATA,__mod_init_func',
        f'--globalize-symbol={sym}',
        src_obj,
        dst_late,
    ])
    require(
        text_bytes(src_obj) == text_bytes(dst_late),
        f'{source_filename}: __text changed during late-init staging',
    )
    secs = {s['name'] for g in macho_arm64e(dst_late.read_bytes())['segments'] for s in g['sections']}
    require('__mod_init_func' not in secs, f'__mod_init_func remained in {dst_late.name}')


def write_support_cpp(dst: Path, abi: dict, is_macos: bool) -> None:
    """Emit strong C++ support routines and strong arm64e fallbacks for optional weak_import hooks."""
    need_planar_stubs = '_native_legacy_surface_plane_offset' not in abi['bindings']
    planar_block = '''
extern "C" uint64_t native_legacy_surface_plane_offset(OSObject *, uint32_t) { return 0; }
extern "C" uint64_t native_legacy_surface_plane_stride(OSObject *, uint32_t) { return 0; }
extern "C" uint64_t native_legacy_surface_plane_width(OSObject *, uint32_t) { return 0; }
extern "C" uint64_t native_legacy_surface_plane_height(OSObject *, uint32_t) { return 0; }
extern "C" uint64_t native_legacy_surface_plane_element(OSObject *, uint32_t) { return 0; }
extern "C" uint64_t native_legacy_surface_plane_size(OSObject *, uint32_t) { return 0; }
extern "C" OSObject *native_legacy_surface_copy_value(OSObject *, const char *, uint32_t *) { return nullptr; }
''' if need_planar_stubs else ''
    dst.write_text(f'''// SPDX-License-Identifier: BSD-2-Clause-Patent
// Generated by build-j716f-display-keystore-27.py for TB-J716F (4 KiB arm64e).
// Provides the 27 default IOSurface factory, descriptor-backed allocation size getter,
// and strong fallbacks (not weak, which emits chained-fixup imports rejected by XnuPrelink)
// for optional GopFramebuffer and AppleKeyStoreState weak_import hooks not yet linked in M0.
#include <IOKit/IOMemoryDescriptor.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
#include <stdint.h>

struct NativeAdrenoSurfaceFenceInfo;

extern "C" IOMemoryDescriptor *native_legacy_surface_descriptor(OSObject *);
extern "C" OSObject *native_legacy_surface_create(OSObject *, void *, OSDictionary *);
extern "C" IOReturn native_legacy_surface_allocate(OSObject *);
extern "C" uint64_t native_legacy_surface_width(OSObject *);
extern "C" uint64_t native_legacy_surface_height(OSObject *);
extern "C" uint64_t native_legacy_surface_stride(OSObject *);
extern "C" uint32_t native_legacy_surface_format(OSObject *);
extern "C" uint32_t native_legacy_surface_planes(OSObject *);

extern "C" OSObject *native_legacy_default_surface_create(OSObject *root, uint32_t width, uint32_t height) {{
  if (!root || !width || !height || width > 16384 || height > 16384) return nullptr;
  const uint64_t stride = (uint64_t(width) * 4 + 127) & ~uint64_t(127);
  // TB-J716F uses 4 KiB CPU pages on 27 arm64e.
  const uint64_t bytes = (stride * height + 4095) & ~uint64_t(4095);
  OSDictionary *properties = OSDictionary::withCapacity(6);
  if (!properties) return nullptr;
  const char *keys[] = {{"IOSurfaceWidth", "IOSurfaceHeight", "IOSurfaceBytesPerRow",
                         "IOSurfaceBytesPerElement", "IOSurfacePixelFormat", "IOSurfaceAllocSize"}};
  const uint64_t values[] = {{width, height, stride, 4, 0x42475241, bytes}};
  bool valid = true;
  for (unsigned i = 0; i < 6 && valid; ++i) {{
    OSNumber *number = OSNumber::withNumber(values[i], 64);
    valid = number && properties->setObject(keys[i], number);
    if (number) number->release();
  }}
  OSObject *surface = valid ? native_legacy_surface_create(root, nullptr, properties) : nullptr;
  properties->release();
  if (!surface) {{
    printf("[J716F fb27] default surface factory failed\\n");
    return nullptr;
  }}
  const IOReturn status = native_legacy_surface_allocate(surface);
  IOMemoryDescriptor *memory = native_legacy_surface_descriptor(surface);
  valid = status == kIOReturnSuccess && memory && memory->getLength() >= bytes &&
          native_legacy_surface_width(surface) == width &&
          native_legacy_surface_height(surface) == height &&
          native_legacy_surface_stride(surface) == stride &&
          native_legacy_surface_format(surface) == 0x42475241 &&
          native_legacy_surface_planes(surface) == 0;
  printf("[J716F fb27] default surface %p status=0x%x valid=%u %ux%u stride=%llu bytes=%llu\\n",
         surface, static_cast<unsigned>(status), static_cast<unsigned>(valid),
         width, height, static_cast<unsigned long long>(stride),
         static_cast<unsigned long long>(bytes));
  if (!valid) {{
    surface->release();
    return nullptr;
  }}
  return surface;
}}

extern "C" uint64_t native_legacy_surface_allocation(OSObject *surface) {{
  IOMemoryDescriptor *memory = native_legacy_surface_descriptor(surface);
  return memory ? memory->getLength() : 0;
}}

// Strong fallbacks for optional GopFramebuffer weak_import hooks on static arm64e kernel links.
extern "C" {{
void sheng_gpu_note_display_wait(void) {{}}
int sheng_dpu_vblank_register(void (*)(void *), void *) {{ return -1; }}
void sheng_dpu_vblank_arm(bool) {{}}
uint64_t sheng_dpu_vblank_last_abs(void) {{ return 0; }}
bool native_adreno_both_rings_fences(uint32_t *, uint32_t *, uint32_t *, uint32_t *) {{ return false; }}
bool native_adreno_fences(uint32_t *, uint32_t *) {{ return false; }}
bool native_adreno_fences_detail(uint32_t *, uint32_t *, uint32_t *) {{ return false; }}
bool native_adreno_surface_fence(uint64_t, uint64_t, uint64_t, NativeAdrenoSurfaceFenceInfo *) {{ return false; }}
void native_adreno_register_display_wake(void (*)(void *), void *) {{}}
void native_adreno_arm_display_watch(uint32_t, uint32_t, uint32_t, bool) {{}}
void native_adreno_disarm_display_watch(void) {{}}
bool native_adreno_ring_done_lockfree(uint32_t[2], uint32_t *) {{ return false; }}
void native_adreno_scanout_released(void) {{}}
bool native_dpu_ubwc_ready(void) {{ return false; }}
void native_dpu_set_scanout_slot(unsigned, uint64_t) {{}}
bool native_dpu_retain_ubwc_companion(uint64_t, IOMemoryDescriptor **, uint32_t *, uint32_t *, uint32_t *, uint32_t *) {{ return false; }}
bool native_dpu_query_ubwc_surface(uint64_t, uint32_t *, uint32_t *, uint32_t *, uint32_t *) {{ return false; }}
bool native_dpu_ubwc_companion_matches(uint64_t, const IOMemoryDescriptor *, bool) {{ return false; }}
IOReturn qcom_dsi_backlight_set_level(int32_t) {{ return kIOReturnUnsupported; }}
IOReturn sheng_backlight_set_level(int32_t) {{ return kIOReturnUnsupported; }}
IOReturn qcom_dsi_backlight_set_nits(int32_t) {{ return kIOReturnUnsupported; }}
// sheng_system_sleeping is defined strongly in package/swpac/J716fSwPacSupport.cpp.
void sheng_display_standby_notify(bool) {{}}
bool sheng_display_standby_mmio_ready(void) {{ return true; }}
bool sheng_display_standby_wait_awake(void) {{ return true; }}
uint32_t native_ufs_dpu_map(unsigned, const uint64_t *, unsigned) {{ return 0; }}
volatile uint32_t native_ufs_dpu_state = 0;
int native_gpu_trace_enabled(void) {{ return 0; }}
void native_gpu_trace_record(uint32_t, uint32_t, const uint64_t *, uint32_t) {{}}

// Strong fallbacks for optional AppleKeyStoreState weak_import hooks.
int native_aks_per_user_not_found(void) {{ return {1 if is_macos else 0}; }}
int native_aks_soft_screen_lock(void) {{ return 0; }}
void native_aks_call_detail(uint32_t, uint32_t, uint64_t, int32_t) {{}}

// Strong fallbacks for optional board/XNU hooks on minimal M0 arm64e static kernel links.
void j716f_rtc_on_store_ready(void) {{}}
void native_exit_trace(int, const char *, int) {{}}
}}
{planar_block}''', encoding='utf-8')


def run_self_test(unixnu_dir: Path | None) -> int:
    """Offline host validation (Windows/Linux/macOS, no Xcode required)."""
    for build, is_macos, expected_slots in (
        ('26C5035r', True, 483),
        ('24A446', False, 379),
    ):
        abi_path = SCRIPT_DIR / f'legacy-display-{build}.json'
        require(abi_path.is_file(), f'missing fixture: {abi_path}')
        abi = json.loads(abi_path.read_text(encoding='utf-8'))
        header, slots, pure, base_slots = generate_legacy_abi_header(abi, abi_path.name, is_macos)
        require(len(slots) == expected_slots, f'{build}: expected {expected_slots} slots, got {len(slots)}')
        require(len(pure) > 0, f'{build}: expected pure virtual slots')
        if is_macos:
            require('#define NATIVE_LEGACY_MACOS 1' in header, 'macOS header missing NATIVE_LEGACY_MACOS')
            require('_native_legacy_relbufinfo_notify_dispatch' in abi['bindings'], '26C5035r missing relbufinfo binding')
            require('protectionBits' in abi['methods'], '26C5035r missing protectionBits')
            aes_path = SCRIPT_DIR / f'software-aes-{build}.json'
            require(aes_path.is_file(), f'missing SoftwareAES fixture: {aes_path}')
            aes_abi = json.loads(aes_path.read_text(encoding='utf-8'))
            require(aes_abi['kernelcache_sha256'] == abi['kernelcache_sha256'], 'SoftwareAES kernelcache SHA-256 mismatch')
            require(int(aes_abi['instance_size'], 16) == 0x120, 'SoftwareAES instance size must be 0x120')
            require(len(aes_abi['slots']) == 285, f'expected 285 IOAESAccelerator slots, got {len(aes_abi["slots"])}')
        print(
            f'SELF-TEST PASS: {build} (macos={is_macos}, slots={len(slots)}, base={base_slots}, '
            f'pure={len(pure)}, bindings={len(abi["bindings"])})'
        )

    if unixnu_dir is not None:
        legacy_src = unixnu_dir / 'drivers/GopFramebuffer/NativeLegacyDisplay.cpp'
        require(legacy_src.is_file(), f'missing {legacy_src}')
        legacy_text = legacy_src.read_text(encoding='utf-8')
        require(DPU_CONST_ANCHOR in legacy_text, 'missing DPU_CONST_ANCHOR in upstream NativeLegacyDisplay.cpp')
        require(DPU_RANGE_ANCHOR in legacy_text, 'missing DPU_RANGE_ANCHOR in upstream NativeLegacyDisplay.cpp')
        for rel in (
            'drivers/GopFramebuffer/NativeGOPPresenter.cpp',
            'drivers/AppleKeyStoreState/NativeKeyStoreEvents.cpp',
            'drivers/SoftwareAES/NativeAES.cpp',
            'drivers/SoftwareAES/OriginalAESABI.h',
        ):
            require((unixnu_dir / rel).is_file(), f'missing upstream file: {rel}')
        print(f'SELF-TEST PASS: upstream UniXNU anchors verified in {unixnu_dir}')
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--unixnu', type=Path, default=None)
    parser.add_argument('--pagesize', default=os.environ.get('UNIXNU_PAGE_SIZE') or '4096')
    cli_args, _ = parser.parse_known_args()

    if cli_args.self_test:
        return run_self_test(cli_args.unixnu)

    sys.path.insert(0, str(ROOT / 'scripts'))
    from kernel_target import ARCH, IOS_VERSION, TRIPLE, check_object  # noqa: E402

    build = os.environ.get('UNIXNU_IPSW_BUILD') or '26C5035r'
    is_macos = os.environ.get('UNIXNU_XNU_TARGET') == 'macosx'
    require(
        ARCH == 'arm64e' and IOS_VERSION.split('.')[0] == '27' and (build, is_macos) in (('24A446', False), ('26C5035r', True)),
        f'supports arm64e iPadOS 27 (24A446) and macOS 27.3 (26C5035r), got arch={ARCH} ios={IOS_VERSION} build={build} macos={is_macos}',
    )

    OUT.mkdir(parents=True, exist_ok=True)
    abi_path = SCRIPT_DIR / f'legacy-display-{build}.json'
    require(abi_path.is_file(), f'missing reviewed ABI fixture: {abi_path}')
    abi = json.loads(abi_path.read_text(encoding='utf-8'))
    slide = int(abi['collection_slide'], 16)

    header_text, slots, pure, base_slots = generate_legacy_abi_header(abi, abi_path.name, is_macos)
    header_path = OUT / 'OriginalLegacyFramebufferABI.h'
    header_path.write_text(header_text, encoding='utf-8')

    record_path = ROOT / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    require(record_path.is_file(), f'missing XNU compile record: {record_path}')
    record = json.loads(record_path.read_text(encoding='utf-8').strip().rstrip(','))
    record_dir = Path(record['directory']).resolve()

    objcopy = find_llvm_tool('llvm-objcopy')
    sdk = run(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path']).strip()

    legacy_src = ROOT / 'drivers/GopFramebuffer/NativeLegacyDisplay.cpp'
    presenter_src = ROOT / 'drivers/GopFramebuffer/NativeGOPPresenter.cpp'
    keystore_src = ROOT / 'drivers/AppleKeyStoreState/NativeKeyStoreEvents.cpp'
    board_display_src = ROOT / 'kits/j716f/display/J716fLegacyDisplayProbe.cpp'
    board_keystore_src = ROOT / 'kits/j716f/display/J716fKeyStoreProbe.cpp'
    for src in (legacy_src, presenter_src, keystore_src, board_display_src, board_keystore_src):
        require(src.is_file(), f'missing source: {src}')

    # 1. Stage SM8250 DPU 6.0 scanout constants into a copy of unmodified NativeLegacyDisplay.cpp.
    staged_dir = OUT / 'staged'
    staged_dir.mkdir(parents=True, exist_ok=True)
    legacy_text = legacy_src.read_text(encoding='utf-8')
    require(DPU_CONST_ANCHOR in legacy_text and DPU_RANGE_ANCHOR in legacy_text,
            'NativeLegacyDisplay SM8250 DPU staging anchors missing')
    legacy_staged = staged_dir / 'NativeLegacyDisplay.cpp'
    legacy_staged.write_text(
        legacy_text.replace(DPU_CONST_ANCHOR, DPU_CONST_SM8250, 1).replace(DPU_RANGE_ANCHOR, DPU_RANGE_SM8250, 1),
        encoding='utf-8',
    )

    legacy_obj = OUT / 'NativeLegacyDisplay.o'
    legacy_flags = ['-I', str(OUT), '-I', str(legacy_src.parent), '-Wno-overloaded-virtual']
    if is_macos:
        legacy_flags.append('-DNATIVE_LEGACY_MACOS=1')
    run(build_cxx_cmd(record, legacy_staged, legacy_obj, legacy_flags, allow_warnings=True), cwd=record_dir)
    check_object(legacy_obj.read_bytes(), legacy_obj.name)

    # Verify every single vtable slot PAC diversity and symbol binding against the reviewed fixture.
    raw = legacy_obj.read_bytes()
    symbols = object_symbols(raw)
    compiled = object_vtable(raw, symbols, '__ZTV19NativeLegacyDisplay', len(slots) + 1)
    require(
        all(compiled[:len(slots)]) and compiled[len(slots)] is None,
        f'expected exact {len(slots)}-slot NativeLegacyDisplay vtable',
    )
    legacy_family = (
        range(*(int(x, 16) for x in abi['family_text']))
        if 'family_text' in abi
        else range(0xfffffe000a27c000, 0xfffffe000a29a000)
    )
    bindings: dict[str, int] = {name: int(va, 16) + slide for name, va in abi['bindings'].items()}
    owned: list[int] = []
    inherited_native: list[int] = []
    for i, entry in enumerate(compiled[:len(slots)]):
        assert entry is not None
        name, word = entry
        require(
            (word >> 63) and ((word >> 48) & 1) and ((word >> 49) & 3) == 0 and ((word >> 32) & 0xffff) == slots[i][1],
            f'NativeLegacyDisplay slot {i} ({name}) PAC diversity {(word >> 32) & 0xffff:#x} != {slots[i][1]:#x}',
        )
        if name.startswith(('__ZN19NativeLegacyDisplay', '__ZNK19NativeLegacyDisplay')):
            owned.append(i)
        elif '25IOMobileFramebufferLegacy' in name:
            require(i not in pure, f'unresolved abstract slot {i}: {name}')
            require(bindings.get(name, slots[i][0] + slide) == slots[i][0] + slide, f'conflicting address for {name}')
            bindings[name] = slots[i][0] + slide
        else:
            require(i < base_slots and slots[i][0] not in legacy_family, f'unexpected non-Legacy slot {i}: {name}')
            inherited_native.append(i)
    require(pure <= set(owned), 'every original abstract slot must be implemented by NativeLegacyDisplay')
    undef_legacy = {n for n, _, k in symbols if k == 1 and 'IOMobileFramebufferLegacy' in n}
    require(undef_legacy <= set(bindings), f'unbound Legacy imports: {sorted(undef_legacy - set(bindings))}')

    legacy_late = OUT / 'NativeLegacyDisplay.late.o'
    stage_late_object(objcopy, legacy_obj, legacy_late, 'NativeLegacyDisplay.cpp')

    # 2. Emit arm64e bti-c trampoline bindings and fixed collection addresses.
    data_syms = {'__ZN25IOMobileFramebufferLegacy10gMetaClassE', '__ZTV25IOMobileFramebufferLegacy'}
    asm_text = '.text\n.p2align 2\n'
    asm_addr = ''
    for name, va in sorted(bindings.items()):
        if name in data_syms:
            asm_addr += f'.globl {name}\n.set {name}, {va:#x}\n'
        else:
            asm_addr += f'.globl {name}.original\n.set {name}.original, {va:#x}\n'
            asm_text += f'.globl {name}\n{name}:\n bti c\n b {name}.original\n'
    bind_s = OUT / 'original-bindings.S'
    addr_s = OUT / 'original-addresses.S'
    bind_s.write_text(asm_text, encoding='utf-8')
    addr_s.write_text(asm_addr, encoding='utf-8')
    bind_o = OUT / 'original-bindings.o'
    addr_o = OUT / 'original-addresses.o'
    for s_in, o_out in ((bind_s, bind_o), (addr_s, addr_o)):
        run(['xcrun', 'clang', '-target', TRIPLE, '-isysroot', sdk, '-c', s_in, '-o', o_out])
        check_object(o_out.read_bytes(), o_out.name)

    # 3. Compile NativeGOPPresenter, J716fLegacyDisplayProbe, J716fKeyStoreProbe,
    #    NativeKeyStoreEvents, and J716fDisplaySupport27.
    presenter_obj = OUT / 'NativeGOPPresenter.o'
    presenter_late = OUT / 'NativeGOPPresenter.late.o'
    run(build_cxx_cmd(record, presenter_src, presenter_obj, ['-I', str(presenter_src.parent)], allow_warnings=True), cwd=record_dir)
    stage_late_object(objcopy, presenter_obj, presenter_late, 'NativeGOPPresenter.cpp')
    check_object(presenter_late.read_bytes(), presenter_late.name)

    probe_flags = ['-DJ716F_DISPLAY_27_MINIMAL=1']
    if is_macos:
        probe_flags.append('-DNATIVE_LEGACY_MACOS=1')
    board_display_obj = OUT / 'J716fLegacyDisplayProbe.o'
    run(build_cxx_cmd(record, board_display_src, board_display_obj, probe_flags, allow_warnings=False), cwd=record_dir)
    check_object(board_display_obj.read_bytes(), board_display_obj.name)

    support_src = OUT / 'J716fDisplaySupport27.cpp'
    support_obj = OUT / 'J716fDisplaySupport27.o'
    write_support_cpp(support_src, abi, is_macos)
    run(build_cxx_cmd(record, support_src, support_obj, [], allow_warnings=False), cwd=record_dir)
    check_object(support_obj.read_bytes(), support_obj.name)

    board_keystore_obj = OUT / 'J716fKeyStoreProbe.o'
    run(build_cxx_cmd(record, board_keystore_src, board_keystore_obj, ['-I', str(keystore_src.parent)], allow_warnings=False), cwd=record_dir)
    check_object(board_keystore_obj.read_bytes(), board_keystore_obj.name)

    keystore_obj = OUT / 'NativeKeyStoreEvents.o'
    keystore_late = OUT / 'NativeKeyStoreEvents.late.o'
    run(build_cxx_cmd(record, keystore_src, keystore_obj, ['-I', str(keystore_src.parent)], allow_warnings=True), cwd=record_dir)
    stage_late_object(objcopy, keystore_obj, keystore_late, 'NativeKeyStoreEvents.cpp')
    check_object(keystore_late.read_bytes(), keystore_late.name)

    members: list[Path] = [
        legacy_late,
        bind_o,
        addr_o,
        presenter_late,
        board_display_obj,
        support_obj,
        board_keystore_obj,
        keystore_late,
    ]
    tracked_sources: list[Path] = [
        legacy_src,
        presenter_src,
        keystore_src,
        board_display_src,
        board_keystore_src,
        abi_path,
    ]

    # 4. On macOS 27.3, bind SoftwareAES (IOCryptoAcceleratorFamily::IOAESAccelerator) so
    #    AppleImage4 finishes matching /defaults and IOKit goes quiet for WindowServer.
    aes_bindings_count = 0
    if is_macos:
        aes_out = OUT / 'software-aes'
        aes_out.mkdir(parents=True, exist_ok=True)
        aes_abi_path = SCRIPT_DIR / f'software-aes-{build}.json'
        aes_src = ROOT / 'drivers/SoftwareAES/NativeAES.cpp'
        aes_probe_src = ROOT / 'kits/j716f/display/J716fSoftwareAesProbe.cpp'
        for p in (aes_abi_path, aes_src, aes_probe_src):
            require(p.is_file(), f'missing macOS SoftwareAES input: {p}')

        aes_abi = json.loads(aes_abi_path.read_text(encoding='utf-8'))
        require(aes_abi['kernelcache_sha256'] == abi['kernelcache_sha256'], 'SoftwareAES fixture kernelcache mismatch')
        require(int(aes_abi['instance_size'], 16) == 0x120, 'IOAESAccelerator instance size mismatch')

        aes_obj = aes_out / 'NativeAES.o'
        aes_late = aes_out / 'NativeAES.late.o'
        run(
            build_cxx_cmd(record, aes_src, aes_obj, ['-DNATIVE_AES_DARWIN26=1', '-I', str(aes_src.parent)], allow_warnings=True),
            cwd=record_dir,
        )
        check_object(aes_obj.read_bytes(), aes_obj.name)

        aes_raw = aes_obj.read_bytes()
        aes_syms = object_symbols(aes_raw)
        aes_slots = [(int(t, 16), int(d, 16)) for t, d in aes_abi['slots']]
        aes_pure = int(aes_abi['pure_target'], 16)
        aes_bindings = {n: int(v, 16) + slide for n, v in aes_abi['bindings'].items()}
        aes_family = ('19IOCryptoAccelerator', '16IOAESAccelerator')
        aes_own = ('__ZN9NativeAES', '__ZNK9NativeAES')
        aes_entries = object_vtable(aes_raw, aes_syms, '__ZTV9NativeAES', len(aes_slots) + 1)
        require(
            all(aes_entries[:len(aes_slots)]) and aes_entries[len(aes_slots)] is None,
            f'expected exact {len(aes_slots)}-slot NativeAES vtable',
        )
        for i, entry in enumerate(aes_entries[:len(aes_slots)]):
            assert entry is not None
            name, word = entry
            require(
                (word >> 63) and ((word >> 48) & 1) and ((word >> 49) & 3) == 0 and ((word >> 32) & 0xffff) == aes_slots[i][1],
                f'NativeAES slot {i} ({name}) PAC diversity {(word >> 32) & 0xffff:#x} != {aes_slots[i][1]:#x}',
            )
            if name.startswith(aes_own):
                continue
            if any(c in name for c in aes_family):
                require(aes_slots[i][0] != aes_pure, f'NativeAES abstract slot {i}: {name}')
                require(aes_bindings.setdefault(name, aes_slots[i][0] + slide) == aes_slots[i][0] + slide,
                        f'NativeAES slot {i} conflicting address for {name}')
            else:
                require(i < base_slots, f'NativeAES slot {i} ({name}) outside IOService base slots')

        aes_used = {n for n, _, k in aes_syms if k == 1 and any(c in n for c in aes_family)}
        require(not (aes_used - set(aes_bindings)), f'unbound IOAESAccelerator imports: {sorted(aes_used - set(aes_bindings))}')
        aes_used |= {
            e[0] for e in aes_entries[:len(aes_slots)]
            if e is not None and not e[0].startswith(aes_own) and any(c in e[0] for c in aes_family)
        }
        aes_txt = '.text\n.p2align 2\n'
        aes_addr = ''
        for name in sorted(aes_used):
            va = aes_bindings[name]
            if name.endswith('10gMetaClassE') or name.startswith('__ZTV'):
                aes_addr += f'.globl {name}\n.set {name}, {va:#x}\n'
            else:
                aes_addr += f'.globl {name}.original\n.set {name}.original, {va:#x}\n'
                aes_txt += f'.globl {name}\n{name}:\n bti c\n b {name}.original\n'
        aes_bind_s = aes_out / 'aes-bindings.S'
        aes_addr_s = aes_out / 'aes-addresses.S'
        aes_bind_s.write_text(aes_txt, encoding='utf-8')
        aes_addr_s.write_text(aes_addr, encoding='utf-8')
        aes_bind_o = aes_out / 'aes-bindings.o'
        aes_addr_o = aes_out / 'aes-addresses.o'
        for s_in, o_out in ((aes_bind_s, aes_bind_o), (aes_addr_s, aes_addr_o)):
            run(['xcrun', 'clang', '-target', TRIPLE, '-isysroot', sdk, '-c', s_in, '-o', o_out])
            check_object(o_out.read_bytes(), o_out.name)
        stage_late_object(objcopy, aes_obj, aes_late, 'NativeAES.cpp')
        check_object(aes_late.read_bytes(), aes_late.name)

        aes_probe_obj = aes_out / 'J716fSoftwareAesProbe.o'
        run(build_cxx_cmd(record, aes_probe_src, aes_probe_obj, [], allow_warnings=False), cwd=record_dir)
        check_object(aes_probe_obj.read_bytes(), aes_probe_obj.name)

        members.extend([aes_late, aes_bind_o, aes_addr_o, aes_probe_obj])
        tracked_sources.extend([aes_src, aes_abi_path, aes_probe_src])
        aes_bindings_count = len(aes_used)

    # 5. Archive libNativeLegacyDisplay.late.a atomically and write build-report.json.
    archive = OUT / 'libNativeLegacyDisplay.late.a'
    temp_archive = OUT / 'libNativeLegacyDisplay.late.new.a'
    temp_archive.unlink(missing_ok=True)
    run(['xcrun', 'ar', 'rcs', temp_archive, *members])
    temp_archive.replace(archive)

    def rel_key(p: Path) -> str:
        try:
            return str(p.relative_to(ROOT))
        except ValueError:
            return str(p)

    report = {
        'schema_version': 1,
        'build': build,
        'macos': is_macos,
        'page_size': int(cli_args.pagesize),
        'kernelcache_sha256': abi['kernelcache_sha256'],
        'generated_abi_sha256': sha256_file(header_path),
        'archive_sha256': sha256_file(archive),
        'virtual_entries': len(slots),
        'owned_entries': owned,
        'inherited_native_entries': inherited_native,
        'bindings_count': len(bindings),
        'aes_bindings_count': aes_bindings_count,
        'members': [m.name for m in members],
        'source_sha256': {rel_key(p): sha256_file(p) for p in tracked_sources},
        'hardware_tested': False,
    }
    (OUT / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(
        f'j716f-display-keystore-27: PASS ({build}, macos={is_macos}, {len(members)} objects, '
        f'{len(bindings)} legacy + {aes_bindings_count} AES bindings, archive={archive.stat().st_size} B)'
    )
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
