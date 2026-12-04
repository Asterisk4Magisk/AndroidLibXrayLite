"""Build existing gomobile bindings plus a CLI sharing their Go runtime (Python 3.10+)."""
import argparse
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import tempfile
import zipfile

ARCHES = {
    'arm': ('armeabi-v7a', 'armv7a-linux-androideabi'),
    'arm64': ('arm64-v8a', 'aarch64-linux-android'),
    '386': ('x86', 'i686-linux-android'),
    'amd64': ('x86_64', 'x86_64-linux-android'),
}
LDFLAGS = '-s -w -buildid= -checklinkname=0'


def rename_function(source, old, new):
    pattern = f'func {old}() {{'
    if source.count(pattern) != 1:
        raise ValueError(f'Upstream changed: expected exactly one {pattern}')
    return source.replace(pattern, f'func {new}() {{')


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise ValueError(f'Upstream changed: expected exactly one {old!r}')
    return source.replace(old, new)


def prepare_core_sources(repo, core, env):
    files = []
    for name, old, new in (
        ('common/buf/buffer.go', '\t"io"', '\t"io"\n\t"sync"'),
        ('common/buf/buffer.go', '\tbytespools\n)', '\tbytespools\n\tbridgePackets\n)'),
        ('common/buf/buffer.go', '// Release recycles the buffer into an internal buffer pool.',
         '''// The stock 8 KiB pool would round Size plus the bridge header to 32 KiB.
const bridgePacketHeadroom = 96

type bridgePacketSlot [Size + bridgePacketHeadroom + 1]byte

var bridgePacketPool = sync.Pool{New: func() any { return new(bridgePacketSlot) }}

// ReadBridgeUDPPacket reads directly into a pooled packet with headroom.
// One extra byte lets the caller detect a datagram beyond limit.
func ReadBridgeUDPPacket(headroom, limit int32, read func([]byte) (int, net.Addr, error)) (*Buffer, int, net.Addr, error) {
	var b *Buffer
	size := headroom + limit + 1
	if size <= Size+bridgePacketHeadroom+1 {
		slot := bridgePacketPool.Get().(*bridgePacketSlot)
		b = &Buffer{v: slot[:], ownership: bridgePackets}
	} else {
		b = NewWithSize(size)
	}
	n, from, err := read(b.v[headroom:size])
	b.start, b.end = headroom, headroom+int32(n)
	return b, n, from, err
}

// Release recycles the buffer into an internal buffer pool.'''),
        ('common/buf/buffer.go', '\tcase bytespools:\n\t\tbytespool.Free(p)',
         '\tcase bytespools:\n\t\tbytespool.Free(p)\n\tcase bridgePackets:\n\t\tbridgePacketPool.Put((*bridgePacketSlot)(p))'),
        ('common/buf/buffer.go', '// Advance cuts the buffer at the given position.',
         '''// Prepend extends the buffer into available headroom and returns its contents.
func (b *Buffer) Prepend(n int32) []byte {
	if n > b.start {
		return nil
	}
	b.start -= n
	return b.Bytes()
}

// Advance cuts the buffer at the given position.'''),
        ('proxy/socks/server.go', 'return NewServer(ctx, config.(*ServerConfig))',
         'return newFlowServer(ctx, config.(*ServerConfig))'),
        ('app/proxyman/inbound/worker.go',
         '\th, err := udp.ListenUDP(ctx, w.address, w.port, w.stream, udp.HubCapacity(256))',
         '''\toptions := []udp.HubOption{udp.HubCapacity(256)}
	if bridge, ok := w.proxy.(interface{ BridgeUDPHeaderSize() int }); ok {
		options = append(options, udp.HubBridgeUDPHeader(bridge.BridgeUDPHeaderSize()))
	}
	h, err := udp.ListenUDP(ctx, w.address, w.port, w.stream, options...)'''),
        ('transport/internet/udp/hub.go', 'type Hub struct {',
         '''// HubBridgeUDPHeader reserves wire space for the private bridge header.
func HubBridgeUDPHeader(headerSize int) HubOption {
	return func(h *Hub) { h.bridgeWireLimit = buf.Size + headerSize }
}

type Hub struct {
	bridgeWireLimit int'''),
        ('transport/internet/udp/hub.go',
         '''		buffer := buf.New()
		var noob int
		var udpAddr *net.UDPAddr
		rawBytes := buffer.Extend(buf.Size)

		var n int
		var err error
		if h.udpConn != nil {
			n, noob, _, udpAddr, err = ReadUDPMsg(h.udpConn, rawBytes, oobBytes)
		} else {
			var addr net.Addr
			n, addr, err = h.conn.ReadFrom(rawBytes)
			if err == nil {
				udpAddr = addr.(*net.UDPAddr)
			}
		}''',
         '''		var buffer *buf.Buffer
		var noob int
		var udpAddr *net.UDPAddr
		var n int
		var err error
		if h.bridgeWireLimit > 0 {
			read := h.conn.ReadFrom
			if h.udpConn != nil {
				read = func(p []byte) (int, net.Addr, error) {
					size, controlLen, _, addr, readErr := ReadUDPMsg(h.udpConn, p, oobBytes)
					noob = controlLen
					return size, addr, readErr
				}
			}
			var addr net.Addr
			buffer, n, addr, err = buf.ReadBridgeUDPPacket(0, int32(h.bridgeWireLimit), read)
			if internet.IsOversizedBridgeUDP(n, h.bridgeWireLimit, err) {
				buffer.Release()
				continue
			}
			if err == nil {
				udpAddr = addr.(*net.UDPAddr)
			}
		} else {
			buffer = buf.New()
			rawBytes := buffer.Extend(buf.Size)
			if h.udpConn != nil {
				n, noob, _, udpAddr, err = ReadUDPMsg(h.udpConn, rawBytes, oobBytes)
			} else {
				var addr net.Addr
				n, addr, err = h.conn.ReadFrom(rawBytes)
				if err == nil {
					udpAddr = addr.(*net.UDPAddr)
				}
			}
		}'''),
        ('common/session/session.go', 'type Inbound struct {',
         'type Inbound struct {\n'
         '\t// ProcessLookup retains attribution captured by the private bridge.\n'
         '\tProcessLookup func() (int, string, string, error)\n'),
        ('app/router/condition.go',
         'net.FindProcess(network, srcIP, uint16(srcPort), dstIP, uint16(dstPort))',
         'findFlowProcess(ctx, net.FindProcess, network, srcIP, uint16(srcPort), dstIP, uint16(dstPort))'),
        ('app/router/condition.go', 'type ProcessNameMatcher struct {',
         'type ProcessNameMatcher struct {\n\tPackageAppIDs []uint32\n'),
        ('app/router/condition.go', 'return &ProcessNameMatcher{',
         'return &ProcessNameMatcher{\n\t\tPackageAppIDs: flowPackageAppIDs(names),'),
        ('app/router/condition.go', 'slices.Contains(m.ProcessNames, name)',
         'matchFlowProcessName(m.ProcessNames, m.PackageAppIDs, pid, name)'),
        ('app/router/lua.go',
         'return finder(network, sources[0].String(), uint16(ctx.GetSourcePort()), targetIP, targetPort)',
         'return findFlowProcess(ctx, finder, network, sources[0].String(), uint16(ctx.GetSourcePort()), targetIP, targetPort)'),
        ('proxy/freedom/freedom.go',
         '\t\trawConn, err := dialer.Dial(ctx, destination)',
         '\t\tdialCtx := ctx\n'
         '\t\tif destination.Network == net.Network_UDP && !h.usesDialerProxy && len(outbounds) == 1 &&\n'
         '\t\t\tdestination.Address.Family().IsIP() && destination.Address == origTargetAddr &&\n'
         '\t\t\th.config.DestinationOverride == nil && h.config.ProxyProtocol == 0 {\n'
         '\t\t\tdialCtx = internet.WithBridgeUDPOutbound(ctx, h, destination)\n'
         '\t\t}\n'
         '\t\trawConn, err := dialer.Dial(dialCtx, destination)'),
        ('proxy/freedom/freedom.go',
         '''	b := buf.New()
	b.Resize(0, buf.Size)
	for {
		n, d, err := r.PacketConnWrapper.ReadFrom(b.Bytes())''',
         '''	var b *buf.Buffer
	var n int
	var d net.Addr
	var err error
	for {
		b, n, d, err = internet.ReadBridgeUDP(r.PacketConnWrapper.PacketConn, b)'''),
        ('transport/internet/system_dialer.go',
         '\t\tif sockopt != nil || len(Controllers) > 0 {',
         '''\t\tControllersLock.Lock()
        controllers := Controllers
        ControllersLock.Unlock()
        if sockopt != nil || len(controllers) > 0 {'''),
        ('transport/internet/system_dialer.go',
         'for _, ctl := range Controllers {\n\t\t\t\t\tif err := ctl(network, destAddr.String()',
         'for _, ctl := range controllers {\n\t\t\t\t\tif err := ctl(network, destAddr.String()'),
        ('transport/internet/system_dialer.go',
         '\t\tpacketConn, err := lc.ListenPacket(ctx, srcAddr.Network(), srcAddr.String())',
         '\t\tlisten := func() (net.PacketConn, error) {\n'
         '\t\tpacketConn, err := lc.ListenPacket(ctx, srcAddr.Network(), srcAddr.String())'),
        ('transport/internet/system_dialer.go',
         '''		if err != nil {
			return nil, err
		}
		return &net.PacketConnWrapper{''',
         '''		return packetConn, err
		}
		var packetConn net.PacketConn
		if len(controllers) > 0 {
			// A controller may apply peer-specific policy before each bind.
			packetConn, err = listen()
		} else {
			packetConn, err = listenBridgeUDP(ctx, dest, destAddr, srcAddr, sockopt, listen)
		}
		if err != nil {
			return nil, err
		}
		return &net.PacketConnWrapper{'''),
        ('transport/internet/memory_settings.go',
         '\t\tdialUDP := func(ctx context.Context, dest net.Destination) (net.PacketConn, net.Addr, error) {',
         '''\t\tdialUDP := func(ctx context.Context, dest net.Destination) (net.PacketConn, net.Addr, error) {
			// UDP masks can own read deadlines and exchange packets with other endpoints.
			if len(udpMasks) != 0 {
				ctx = withoutBridgeUDP(ctx)
			}'''),
    ):
        target = core / name
        target.write_text(replace_once(target.read_text(), old, new), encoding='utf-8')
        files.append(target)
    for target, source in (
        ('proxy/socks/asterisk_flow.go', 'xray.go.txt'),
        ('transport/internet/asterisk_bridge_udp.go', 'xray_udp.go.txt'),
        ('app/router/asterisk_flow.go', 'router.go.txt'),
        ('app/router/asterisk_flow_test.go', 'router_test.go.txt'),
    ):
        target = core / target
        shutil.copyfile(repo / 'native/flowmeta' / source, target)
        files.append(target)
    run(['gofmt', '-w', *dict.fromkeys(files)], core, env)


def build_system_dns_helper(repo, work, env):
    sdk = pathlib.Path(env['ANDROID_HOME']).resolve()
    android_jar = sdk / 'platforms/android-37.0/android.jar'
    d8 = sdk / 'build-tools/37.0.0/lib/d8.jar'
    for required in (android_jar, d8):
        if not required.is_file():
            raise ValueError(f'Android SDK component missing: {required}')
    suffix = '.exe' if os.name == 'nt' else ''
    java_home = env.get('JAVA_HOME')
    def java_tool(name):
        return pathlib.Path(java_home) / 'bin' / (name + suffix) if java_home else name + suffix
    classes = work / 'system-dns-classes'
    dex = work / 'system-dns-dex'
    for directory in (classes, dex):
        shutil.rmtree(directory, ignore_errors=True)
        directory.mkdir()
    run([java_tool('javac'), '--release', '8', '-classpath', android_jar,
         '-d', classes, *sorted((repo / 'native/systemdns/java').rglob('*.java'))], repo, env)
    run([java_tool('java'), '-cp', d8, 'com.android.tools.r8.D8', '--release',
         '--min-api', '26', '--lib', android_jar, '--output', dex,
         *sorted(classes.rglob('*.class'))], repo, env)
    if sorted(path.name for path in dex.iterdir()) != ['classes.dex']:
        raise ValueError('System DNS helper must fit in one dex')
    return dex / 'classes.dex'


def package_aar(baseline, target, artifacts):
    replacements = {}
    for abi, (core, launcher) in artifacts.items():
        replacements[f'jni/{abi}/libgojni.so'] = core
        replacements[f'jni/{abi}/libxray.so'] = launcher
    with zipfile.ZipFile(baseline) as original, zipfile.ZipFile(target, 'w', zipfile.ZIP_DEFLATED) as result:
        expected = {f'jni/{abi}/libgojni.so' for abi in artifacts}
        actual = {name for name in original.namelist() if name.startswith('jni/') and name.endswith('.so')}
        if actual != expected:
            raise ValueError(f'Unexpected gomobile native entries: {actual}')
        for entry in original.infolist():
            if entry.filename not in replacements:
                result.writestr(entry, original.read(entry))
        for name, path in replacements.items():
            entry = zipfile.ZipInfo(name)
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = 0o100755 << 16
            result.writestr(entry, path.read_bytes())


def run(command, cwd, env, log=None):
    print('+ ' + ' '.join(map(str, command)), flush=True)
    result = subprocess.run(list(map(str, command)), cwd=cwd, env=env, text=True, errors='replace',
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if log:
        pathlib.Path(log).write_text(result.stdout, encoding='utf-8')
    if result.returncode:
        raise RuntimeError(result.stdout)
    return result.stdout.strip()


def build(args, work):
    repo = pathlib.Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    for name in ('GOOS', 'GOARCH', 'GOARM', 'CC', 'CXX', 'CGO_ENABLED'):
        env.pop(name, None)
    ndk = pathlib.Path(env['ANDROID_NDK_HOME']).resolve()
    host = {'Windows': 'windows-x86_64', 'Linux': 'linux-x86_64', 'Darwin': 'darwin-x86_64'}[platform.system()]
    suffix = '.exe' if os.name == 'nt' else ''
    clang = ndk / 'toolchains/llvm/prebuilt' / host / ('bin/clang' + suffix)
    if not clang.is_file():
        raise ValueError(f'NDK clang missing: {clang}')
    tools, temp = work / 'tools', work / 'tmp'
    tools.mkdir(exist_ok=True)
    temp.mkdir(exist_ok=True)
    env.update(GOBIN=str(tools), TEMP=str(temp), TMP=str(temp), TMPDIR=str(temp))
    env['PATH'] = str(tools) + os.pathsep + env['PATH']
    # go list can return an empty module directory until its source is downloaded.
    run(['go', 'mod', 'download', 'github.com/xtls/xray-core'], repo, env)
    upstream = pathlib.Path(run(['go', 'list', '-m', '-f', '{{.Dir}}', 'github.com/xtls/xray-core'], repo, env))
    core, source = work / 'core', work / 'source'
    shutil.copytree(upstream, core, dirs_exist_ok=True)
    # copytree preserves the module cache's read-only file and directory modes.
    core.chmod(core.stat().st_mode | 0o200)
    for original in core.rglob('*'):
        original.chmod(original.stat().st_mode | 0o200)
    prepare_core_sources(repo, core, env)

    def ignore_source(directory, names):
        ignored = set(shutil.ignore_patterns('.git', '.idea', '__pycache__', '*.aar', '*.jar')(directory, names))
        ignored.update(name for name in names if (pathlib.Path(directory) / name).resolve() == work.resolve())
        return ignored

    shutil.copytree(repo, source, ignore=ignore_source, dirs_exist_ok=True)
    run(['go', 'mod', 'edit', '-replace=github.com/xtls/xray-core=' + str(core)], source, env)
    mobile = run(['go', 'list', '-m', '-f', '{{.Version}}', 'golang.org/x/mobile'], repo, env)
    for tool in ('gomobile', 'gobind'):
        run(['go', 'install', f'golang.org/x/mobile/cmd/{tool}@{mobile}'], repo, env)
    baseline = work / 'baseline.aar'
    output = run([tools / ('gomobile' + suffix), 'bind', '-work', '-x', '-target',
                  ','.join('android/' + arch for arch in args.arch), '-androidapi', str(args.api),
                  '-trimpath', '-ldflags=' + LDFLAGS, '-o', baseline, '.'], source, env, work / 'gomobile.log')
    matches = re.findall(r'^WORK=(.+)$', output, re.MULTILINE)
    if not matches:
        raise ValueError('gomobile did not report its work directory')
    generated = pathlib.Path(matches[-1].strip())
    helper_dex = build_system_dns_helper(repo, work, env)
    artifacts = {}
    for arch in args.arch:
        abi, triple = ARCHES[arch]
        module = generated / ('src-android-' + arch)
        source = module / 'gobind'
        for filename, old, new in [('main.go', 'main', 'xrayCLIMain'), ('run.go', 'init', 'initXrayCLI')]:
            text = rename_function((core / 'main' / filename).read_text(), old, new)
            if filename == 'run.go':
                # Configuration tests start no observer; a running service
                # starts it before loading configuration.
                anchor = '\tprintVersion()\n\tserver, err := startXray()\n'
                text = replace_once(text, anchor, '\tprintVersion()\n\tif !*test {\n'
                                    '\t\tdefer startSystemDNS()()\n\t}\n\tserver, err := startXray()\n')
            (source / ('xray_' + filename)).write_text(text, encoding='utf-8')
        # The CLI's system DNS package lives in gomobile's module, keeping the
        # generated dex out of the checkout and the package out of the JNI API.
        systemdns = module / 'systemdns'
        systemdns.mkdir(exist_ok=True)
        for file in (repo / 'native/systemdns').glob('*.go'):
            if not file.name.endswith('_test.go'):
                shutil.copyfile(file, systemdns / file.name)
        shutil.copyfile(helper_dex, systemdns / 'helper.dex')
        shutil.copyfile(core / 'main/version.go', source / 'xray_version.go')
        shutil.copyfile(repo / 'native/cli/export.go.txt', source / 'cli_export.go')
        native = work / abi
        native.mkdir(exist_ok=True)
        target = f'--target={triple}{args.api}'
        android_env = dict(env, GOOS='android', GOARCH=arch, CGO_ENABLED='1',
                           CC=f'"{clang}" {target}', GOARM='7')
        library, launcher = native / 'libgojni.so', native / 'libxray.so'
        run(['go', 'build', '-trimpath', '-ldflags=' + LDFLAGS, '-buildmode=c-shared',
             '-o', library, './gobind'], module, android_env, native / 'build.log')
        run([clang, target, '-O2', '-fPIE', '-pie', '-Wall', '-Wextra', '-Werror',
             '-Wl,-z,max-page-size=16384', '-o', launcher, repo / 'native/cli/launcher.c', '-ldl'], repo, env)
        artifacts[abi] = (library, launcher)
    target = pathlib.Path(args.output).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    staged = work / 'shared.aar'
    package_aar(baseline, staged, artifacts)
    # Build fully before replacing the caller's outputs.
    shutil.copyfile(staged, target)
    shutil.copyfile(work / 'baseline-sources.jar', target.with_name(target.stem + '-sources.jar'))
    (work / 'build-info.json').write_text(json.dumps({'gomobile_work': str(generated), 'abis': list(artifacts),
        'mobile': mobile, 'core': str(core), 'output': str(target)}, indent=2))
    print(f'Built {target}', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--arch', nargs='+', choices=ARCHES, default=list(ARCHES))
    parser.add_argument('--api', type=int, default=24)
    parser.add_argument('--output', default='libv2ray.aar')
    parser.add_argument('--work-dir', help='Retain generated sources and logs here')
    args = parser.parse_args()
    if args.api < 24 or len(args.arch) != len(set(args.arch)):
        parser.error('API must be >= 24 and architectures must be unique')
    if args.work_dir:
        work = pathlib.Path(args.work_dir).resolve()
        work.mkdir(parents=True, exist_ok=True)
        build(args, work)
    else:
        with tempfile.TemporaryDirectory(prefix='xray-shared-') as temp:
            build(args, pathlib.Path(temp))


if __name__ == '__main__':
    main()
