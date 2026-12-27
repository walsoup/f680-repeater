import os, re, sys, subprocess, shlex, concurrent.futures, time

ROOT = os.environ.get('F680_BUILD_ROOT', os.path.join(os.environ.get('TEMP', '/tmp'), 'opencode'))
DRV = os.path.join(ROOT, 'build', 'mt7603_wifi')
K = os.path.join(ROOT, 'kernel', 'linux-4.1.25')
NDK = os.environ.get(
    'F680_NDK_TOOLCHAIN',
    os.path.join(
        os.environ.get('ANDROID_NDK_HOME', os.path.expanduser('~/AppData/Local/Android/Sdk/ndk/28.0.13004108')),
        'toolchains', 'llvm', 'prebuilt', 'windows-x86_64',
    ),
)
CLANG = os.path.join(NDK, 'bin', 'clang.exe')
LLD = os.path.join(NDK, 'bin', 'ld.lld.exe')
OBJ = os.path.join(ROOT, 'build', 'objs')
DUMP = os.path.join(ROOT, 'build', 'dump.txt')

text = open(DUMP).read()
def section(name):
    m = re.search(r'==%s==\n(.*?)\n==[A-Z]+==' % name, text, re.S)
    return m.group(1).strip() if m else ''

wflags_raw = section('WFLAGS').split()
objs_raw = section('TOPMODS').split()
modname = section('MODNAME')

# clean WFLAGS: drop -Werror, -Wall etc, strip relative include
wflags = []
skip_next = False
for w in wflags_raw:
    if w in ('-Werror', '-Wall', '-Wstrict-prototypes', '-Wno-trigraphs'):
        continue
    if w == '-I./include':
        wflags += ['-I' + os.path.join(DRV, 'include')]
        continue
    wflags.append(w)

objs = []
for o in objs_raw:
    # '../../ap/ap.o' relative to os/linux
    rel = os.path.normpath(os.path.join('os', 'linux', o))
    if rel not in objs:
        objs.append(rel)

modname = modname or 'mt7603e_ap'
for extra in ('common/op_class.o', 'os/linux/zte_compat.o', 'common/pmf.o'):
    extra = os.path.normpath(extra)
    if extra not in objs:
        objs.append(extra)
outbase = modname
test_build = len(sys.argv) > 2 and sys.argv[2] == 'test'
if test_build:
    modname = 'mt7603etest'
    outbase = modname

kinc = [
    '-I', os.path.join(K, 'arch', 'arm', 'include'),
    '-I', os.path.join(K, 'arch', 'arm', 'include', 'generated'),
    '-I', os.path.join(K, 'arch', 'arm', 'include', 'uapi'),
    '-I', os.path.join(K, 'arch', 'arm', 'include', 'generated', 'uapi'),
    '-I', os.path.join(K, 'include'),
    '-I', os.path.join(K, 'include', 'uapi'),
    '-I', os.path.join(K, 'include', 'generated'),
    '-I', os.path.join(K, 'include', 'generated', 'uapi'),
]

common = [
    CLANG,
    '--target=armv7-linux-gnueabi',
    '-march=armv7-a',
    '-marm',
    '-mfloat-abi=soft',
    '-mabi=aapcs-linux',
    '-mlittle-endian',
    '-msoft-float',
    '-D__LINUX_ARM_ARCH__=7',
    '-D__KERNEL__',
    '-DMODULE',
    '-DKBUILD_MODNAME="%s"' % modname,
    '-DLINUX',
    '-nostdinc',
    '-isystem', os.path.join(NDK, 'lib', 'clang', '19', 'include'),
] + kinc + [
    '-include', os.path.join(K, 'include', 'linux', 'kconfig.h'),
    '-fno-common', '-fno-builtin', '-fno-strict-aliasing', '-fno-stack-protector',
    '-fno-pic', '-fno-pie', '-fno-delete-null-pointer-checks',
    '-fno-optimize-sibling-calls',
    '-funwind-tables',
    '-std=gnu89',
    '-O2',
    '-w',
] + wflags

# default include dir
common += ['-I', os.path.join(DRV, 'include')]
if test_build:
    common += ['-DRTMP_DRV_NAME_OVERRIDE="mt_drv_test"']
else:
    common += ['-DF680_COMPAT_EXPORTS']

def compile_one(rel):
    src = os.path.join(DRV, rel[:-2] + '.c')
    out = os.path.join(OBJ, rel)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    base = os.path.splitext(os.path.basename(rel))[0]
    cmd = common + ['-DKBUILD_BASENAME=%s' % base, '-c', src, '-o', out]
    r = subprocess.run(cmd, capture_output=True, text=True, errors='replace')
    return rel, r.returncode, r.stderr

def main():
    os.makedirs(OBJ, exist_ok=True)
    t = time.time()
    failed = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=int(sys.argv[1]) if len(sys.argv) > 1 else 8) as ex:
        futs = {ex.submit(compile_one, r): r for r in objs}
        for i, fut in enumerate(concurrent.futures.as_completed(futs), 1):
            rel, rc, err = fut.result()
            if rc != 0:
                failed.append((rel, err))
    print('compiled %d/%d in %.1fs' % (len(objs) - len(failed), len(objs), time.time() - t))
    for rel, err in failed[:6]:
        print('=== FAIL', rel)
        lines = [l for l in err.splitlines() if 'error:' in l or 'fatal error' in l]
        print('\n'.join(lines[:12]))
        if not lines:
            print('\n'.join(err.splitlines()[:12]))
    if failed:
        sys.exit(1)

    # generate mod.c
    modc = os.path.join(ROOT, 'build', outbase + '.mod.c')
    modname_saved = 'mt7603e_ap'
    with open(modc, 'w') as f:
        f.write('''#include <linux/module.h>
#include <linux/vermagic.h>
#include <linux/compiler.h>

MODULE_INFO(vermagic, VERMAGIC_STRING);
MODULE_INFO(name, KBUILD_MODNAME);

__visible struct module __this_module
__attribute__((section(".gnu.linkonce.this_module"))) = {
    .name = KBUILD_MODNAME,
    .init = init_module,
#ifdef CONFIG_MODULE_UNLOAD
    .exit = cleanup_module,
#endif
    .arch = MODULE_ARCH_INIT,
};

MODULE_INFO(license, "GPL");
MODULE_INFO(description, "MT7603E AP/APCLI test build");
''')
    modc_obj = os.path.join(OBJ, modname + '.mod.o')
    cmd = common + ['-DKBUILD_BASENAME=%s.mod' % modname, '-c', modc, '-o', modc_obj]
    r = subprocess.run(cmd, capture_output=True, text=True, errors='replace')
    if r.returncode != 0:
        print('mod.c compile failed')
        print(r.stderr[:4000])
        sys.exit(1)

    link_objs = [os.path.join(OBJ, o) for o in objs] + [modc_obj]
    out_ko = os.path.join(ROOT, 'build', outbase + '.ko')
    mod_lds = os.path.join(K, 'scripts', 'module-common.lds')
    cmd = [LLD, '-r', '-m', 'armelf_linux_eabi', '-T', mod_lds, '-o', out_ko] + link_objs
    r = subprocess.run(cmd, capture_output=True, text=True, errors='replace')
    if r.returncode != 0:
        print('link failed')
        print(r.stderr[:4000])
        sys.exit(1)
    print('linked', out_ko, os.path.getsize(out_ko))

if __name__ == '__main__':
    main()
