#!/usr/bin/env python3
"""Unprivileged, bounded TCP/UDP relay with a separate TLS control plane."""
import asyncio
import errno
import base64
import hashlib
import hmac
import secrets
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import ssl
import tempfile
import time
import stat
import sys
import gc
import heapq
import itertools
import tracemalloc
from datetime import datetime, timedelta, timezone
from addresses import read_inventory, dual_stack_available, fresh_checks, read_json
import struct
import platform
import tarfile
import urllib.request
from collections import deque

class SecurityError(ValueError):
    def __init__(self, message, status=403):
        super().__init__(message)
        self.status = status


def address(value):
    ip = ipaddress.ip_address(value)
    return str(getattr(ip, 'ipv4_mapped', None) or ip)


def udp_error(error, fallback):
    code = getattr(error, 'errno', None)
    return 'udp_message_too_large' if code == errno.EMSGSIZE else 'udp_network_unreachable' if code in (errno.ENETUNREACH, errno.EHOSTUNREACH) else fallback


def authentication(value):
    if not isinstance(value, dict) or set(value) != {'type', 'username', 'password_sha256', 'credential_id'}:
        raise SecurityError('Expected a complete authenticated TCP ingress', 422)
    if value['type'] != 'tls-connect' or not isinstance(value['username'], str) or not re.fullmatch(r'[A-Za-z0-9_-]{16,64}', value['username']):
        raise SecurityError('Invalid TCP ingress identity', 422)
    if (not isinstance(value['password_sha256'], str) or not isinstance(value['credential_id'], str)
            or not re.fullmatch(r'[0-9a-f]{64}', value['password_sha256']) or not re.fullmatch(r'[0-9a-f]{32}', value['credential_id'])):
        raise SecurityError('Invalid TCP ingress credential', 422)
    return dict(value)


def public_route(config):
    result = dict(config)
    if 'auth' in result:
        result['auth'] = {key: value for key, value in result['auth'].items() if key != 'password_sha256'}
    return result


def route_source(value):
    try:
        ip = ipaddress.ip_address(value)
        if ip.version == 4 and ip.is_global and not ip.is_multicast: return str(ip)
    except (ValueError, TypeError): pass
    raise SecurityError('Route source must be one public IPv4 address', 422)


def route_permits_peer(config, peer):
    if 'source_ip' not in config: return True
    try: return address(peer) == route_source(config['source_ip'])
    except (ValueError, TypeError, SecurityError): return False


def validate_source(value):
    from urllib.parse import urlsplit
    if not isinstance(value, dict) or set(value) != {'url', 'host_id', 'credential'}:
        raise ValueError('Invalid update source')
    if any(not isinstance(item, str) for item in value.values()):
        raise ValueError('Invalid update source')
    url = urlsplit(value['url'])
    if (len(value['url']) > 1024 or url.scheme != 'https' or not url.hostname
            or url.username or url.password or url.query or url.fragment
            or url.path != '/relay-agent/releases' or url.port not in (None, 443)
            or not re.fullmatch(r'[0-9a-f]{32}', value['host_id'])
            or not re.fullmatch(r'[0-9a-f]{64}', value['credential'])):
        raise ValueError('Invalid update source')
    return dict(value)


class ControllerPolicy:
    def __init__(self, state_dir, atomic):
        self.path = Path(state_dir) / 'controller.json'
        self.atomic = atomic

    def read(self):
        if self.path.is_symlink():
            raise SecurityError('Controller binding is unavailable', 503)
        try:
            result = json.loads(self.path.read_text())
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            raise SecurityError('Controller binding is unavailable', 503) from None
        try:
            valid = (isinstance(result, dict) and set(result) == {'schema', 'origin_ip'} and type(result['schema']) is int and result['schema'] == 1
                     and ipaddress.ip_address(result['origin_ip']).is_global and not ipaddress.ip_address(result['origin_ip']).is_multicast
                     and address(result['origin_ip']) == result['origin_ip'])
        except (ValueError, TypeError):
            valid = False
        if not valid:
            raise SecurityError('Controller binding is invalid', 503)
        return result

    def permits_peer(self, peer):
        if peer is None:
            return True  # In-process dispatch; the network entry point always supplies a peer.
        ip = ipaddress.ip_address(address(peer))
        binding = self.read()
        return ip.is_loopback or binding is None or str(ip) == binding['origin_ip']

    def bind(self, peer, body):
        if not isinstance(body, dict) or set(body) != {'origin_ip'} or peer is None:
            raise SecurityError('Expected the observed controller address', 422)
        try:
            observed = address(peer)
            valid = (ipaddress.ip_address(observed).is_global and not ipaddress.ip_address(observed).is_multicast
                     and address(body['origin_ip']) == observed)
        except (ValueError, TypeError):
            valid = False
        if not valid:
            raise SecurityError('Controller origin must match its observed source address')
        previous = self.read()
        if previous and previous['origin_ip'] != observed:
            raise SecurityError('This Relay is already bound to another controller')
        value = {'schema': 1, 'origin_ip': observed}
        if previous is None:
            self.atomic(self.path, value)
            self.path.chmod(0o600)
        return value

    def authorize_route(self, config):
        binding = self.read()
        if binding is None:
            raise SecurityError('Bind the controller before publishing a new route', 409)
        if 'source_ip' in config:
            route_source(config['source_ip'])
            return
        if config.get('auth'):
            if config['transport'] != 'tcp':
                raise SecurityError('TLS CONNECT ingress requires TCP', 422)
            authentication(config['auth'])
        elif config['target_ip'] != binding['origin_ip']:
            raise SecurityError('External destinations require authenticated TLS CONNECT ingress')

    def snapshot(self, routes):
        binding = self.read()
        unsafe = [r['id'] for r in routes if not r.get('auth') and not r.get('source_ip') and (binding is None or r['target_ip'] != binding['origin_ip'])]
        return {'state': 'unpaired' if binding is None else 'legacy_exposed' if unsafe else 'ready',
                'controller_ip': binding['origin_ip'] if binding else None,
                'unauthenticated_external_routes': unsafe,
                'api_source_restricted': binding is not None}


async def connect_request(reader, writer, config):
    """Authenticate before opening upstream; never accept arbitrary CONNECT targets."""
    try:
        raw = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 5)
        if len(raw) > 8192:
            raise ValueError()
        lines = raw.decode('ascii').split('\r\n')
        method, target, version = lines[0].split(' ')
        fields = {}
        for line in lines[1:]:
            if not line:
                continue
            key, value = line.split(':', 1)
            key = key.lower()
            if key in fields:
                raise ValueError()
            fields[key] = value.strip()
        auth = fields.get('proxy-authorization', '')
        if not auth.startswith('Basic '):
            raise ValueError()
        decoded = base64.b64decode(auth[6:], validate=True).decode('ascii')
        username, password = decoded.split(':', 1)
        expected = config['auth']
        valid = hmac.compare_digest(username, expected['username']) & hmac.compare_digest(hashlib.sha256(password.encode()).hexdigest(), expected['password_sha256'])
        ip = ipaddress.ip_address(config['target_ip'])
        destination = (f'[{ip}]' if ip.version == 6 else str(ip)) + ':' + str(config['target_port'])
        if (not valid or method != 'CONNECT' or version != 'HTTP/1.1' or target != destination
                or 'transfer-encoding' in fields or fields.get('content-length', '0') != '0'):
            raise ValueError()
    except (ValueError, UnicodeError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        writer.write(b'HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
        await asyncio.wait_for(writer.drain(), 5)
        raise SecurityError('TCP ingress authentication or destination rejected') from None


VERSION = '1.7.9'


def display_version():
    try:
        manifest = json.loads(Path(__file__).with_name('manifest.json').read_text(encoding='utf-8'))
        value = manifest.get('release_version', VERSION).removeprefix('v')
        if manifest.get('version') == VERSION and re.fullmatch(re.escape(VERSION)+r'(?:-rc\.[1-9]\d*)?', value):
            return value
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    return VERSION
CONFIG_DIR = Path('/etc/vps-control-relay-agent')
STATE_DIR = Path('/var/lib/vps-control-relay-agent')
API_PORT = 9443
PORT_MIN, PORT_MAX = 20000, 20999
MAX_ROUTES, MAX_SESSIONS = 64, 4096
TCP_IDLE_TIMEOUT = 300
# Linux doubles this request. Admission must fund the full burst buffer.
UDP_RECEIVE_BUFFER = 1024 * 1024
UDP_SESSION_IDLE_TIMEOUT = 60


def route_reference(key, config):
    """Keyed opaque generation ID; never hash low-entropy addresses on their own."""
    generation = [config.get(k) for k in ('id', 'transport', 'listen_port', 'target_ip', 'target_port')]
    generation.append(config.get('auth', {}).get('credential_id'))
    if 'source_ip' in config: generation.append(config['source_ip'])
    body = b'relay-diagnostic-route-v1\0' + json.dumps(generation, separators=(',', ':')).encode()
    return hmac.new(key, body, hashlib.sha256).hexdigest()[:32]


SESSION_NUMBERS = {'age_seconds', 'sent_bytes', 'received_bytes', 'reserved_bytes',
                   'client_read_buffer_bytes', 'upstream_read_buffer_bytes',
                   'client_write_buffer_bytes', 'upstream_write_buffer_bytes'}
for _side in ('client', 'upstream'):
    SESSION_NUMBERS.update(_side+'_'+name for name in ('tls_incoming_bytes', 'tls_outgoing_bytes',
        'tls_backlog_bytes', 'tls_backlog_items', 'tls_read_buffer_bytes', 'tls_state', 'tls_app_state',
        'tls_reading_paused', 'tls_writing_paused', 'transport_read_paused', 'transport_closing',
        'read_error_code', 'read_error_traceback_frames'))
SESSION_PHASES = {'admitted', 'authenticating', 'connecting', 'transferring', 'closed'}


def code_location(filename, line):
    """Code metadata only. Never serialize source text, locals, task names or repr."""
    filename = str(filename).replace('\\', '/')
    own = str(Path(__file__)).replace('\\', '/')
    stdlib = str(Path(os.__file__).parent).replace('\\', '/')+'/'
    if filename.rsplit('/',1)[0] == own.rsplit('/',1)[0] and filename.rsplit('/',1)[-1] in ('agent.py','addresses.py'):
        name = filename.rsplit('/',1)[-1]
    elif filename.startswith(stdlib):
        name = 'python/'+filename[len(stdlib):]
        if not re.fullmatch(r'python/[A-Za-z0-9_./-]{1,100}\.py', name) or '..' in name: return None
    else: return None
    return {'file': name, 'line': line} if type(line) is int and line > 0 else None


def await_locations(coroutine):
    frames = []
    for _ in range(8):
        frame = getattr(coroutine, 'cr_frame', None) or getattr(coroutine, 'gi_frame', None)
        if frame is not None:
            location = code_location(frame.f_code.co_filename, frame.f_lineno)
            if location: frames.append(location)
        coroutine = getattr(coroutine, 'cr_await', None) or getattr(coroutine, 'gi_yieldfrom', None)
        if coroutine is None: break
    return frames


class MemoryForensics:
    """Bounded summaries; tracing is started only by the serving process."""
    TRACE_LIMIT = 16*1048576
    MIN_AVAILABLE = 96*1048576

    def __init__(self, *, clock=time.monotonic):
        self.clock = clock
        self.last_detail = self.last_heap = None
        self.previous_rss = None
        self.previous_sites = {}
        self.previous_overhead = 0
        self.restart_at = 0
        self.trace_state = 0  # 0 unavailable, 1 tracing, 2 overhead cap, 3 low headroom
        self.heap_job = None

    def start(self):
        try:
            if not tracemalloc.is_tracing(): tracemalloc.start(4)
            self.trace_state = 1
        except (RuntimeError, MemoryError): self.trace_state = 0

    @staticmethod
    def heap_snapshot(previous_sites):
        """Group immutable trace metadata outside the forwarding loop."""
        started = time.monotonic()
        snapshot = tracemalloc.take_snapshot()
        stats = snapshot.statistics('traceback')
        top = heapq.nlargest(16, stats, key=lambda s:s.size)
        sites, rows = {}, []
        for item in top:
            frames = [loc for frame in item.traceback if (loc := code_location(frame.filename, frame.lineno))]
            if not frames: continue
            key = tuple((f['file'], f['line']) for f in frames)
            previous = previous_sites.get(key)
            rows.append({'frames': frames[-4:], 'size_bytes': item.size, 'blocks': item.count,
                         'previous_size_bytes': previous, 'size_delta_bytes': item.size-previous if previous is not None else None})
            sites[key] = item.size
        return rows, sites, max(0, int((time.monotonic()-started)*1000))

    async def collect(self, metrics, routes):
        now = self.clock()
        available = metrics.get('host_available_bytes')
        low = type(available) is int and available < self.MIN_AVAILABLE
        overhead = tracemalloc.get_tracemalloc_memory() if tracemalloc.is_tracing() else 0
        if tracemalloc.is_tracing() and overhead > self.TRACE_LIMIT:
            tracemalloc.stop()
            self.previous_sites.clear()
            self.trace_state = 2
            self.restart_at = now+300
        elif not tracemalloc.is_tracing() and self.trace_state == 2 and now >= self.restart_at and not low:
            self.start()
        traced, peak = tracemalloc.get_traced_memory() if tracemalloc.is_tracing() else (0, 0)
        metrics.update(python_traced_bytes=traced, python_traced_peak_bytes=peak,
                       python_trace_overhead_bytes=overhead, python_trace_state=self.trace_state,
                       python_allocated_blocks=sys.getallocatedblocks(),
                       loop_ready_handles=len(getattr(asyncio.get_running_loop(), '_ready', ())),
                       loop_scheduled_handles=len(getattr(asyncio.get_running_loop(), '_scheduled', ())))
        rss = metrics.get('rss_bytes')
        growth = (type(rss) is int and self.previous_rss is not None and rss-self.previous_rss >= 16*1048576
                  or overhead-self.previous_overhead >= 1048576)
        if self.last_detail is not None and now-self.last_detail < (5 if growth or low else 300): return None
        self.last_detail = now
        self.previous_rss = rss
        self.previous_overhead = overhead
        detail = {'trace_state': self.trace_state, 'heap_skip_reason': 0, 'heap_sites': [],
                  'tasks': [], 'ready_callbacks': [], 'scheduled_callbacks': [],
                  'gc_counts': list(gc.get_count()), 'gc_collections': [s['collections'] for s in gc.get_stats()]}
        # Never take an allocating snapshot once the host is close to OOM.
        if low: detail['heap_skip_reason'] = 1
        elif not tracemalloc.is_tracing(): detail['heap_skip_reason'] = 2
        elif self.heap_job is not None and not self.heap_job.done(): detail['heap_skip_reason'] = 4
        elif self.last_heap is None or now-self.last_heap >= (15 if growth else 60):
            # Keep forwarding alive during expensive heap grouping.
            job = asyncio.get_running_loop().run_in_executor(None, self.heap_snapshot, dict(self.previous_sites))
            self.heap_job = job
            job.add_done_callback(lambda future: future.exception() if not future.cancelled() else None)
            rows, sites, duration = await asyncio.shield(job)
            detail['heap_sites'] = rows
            self.previous_sites = sites
            self.last_heap = now
            detail['heap_duration_ms'] = duration
            self.heap_job = None
        else: detail['heap_skip_reason'] = 3
        associations = {}
        for route in routes:
            for slot in route.slots:
                for task in slot.tasks or ():
                    associations[task] = (route.diagnostic_ref, slot.reference)
                    if len(associations) >= 4096: break
                if len(associations) >= 4096: break
            if len(associations) >= 4096: break
        groups = {}
        tasks = asyncio.all_tasks()
        for task in itertools.islice(iter(tasks), 4096):
            frames = await_locations(task.get_coro())
            key = tuple((f['file'], f['line']) for f in frames)
            # Group uncorrelated tasks; preserve a bounded sample of opaque bindings.
            if key not in groups and len(groups) >= 64: continue
            row = groups.setdefault(key, {'frames':frames, 'count':0, 'sessions':[]})
            row['count'] += 1
            if task in associations and len(row['sessions']) < 16:
                route_ref, session_ref = associations[task]
                ref = {'route_ref':route_ref, 'session_ref':session_ref}
                if ref not in row['sessions']: row['sessions'].append(ref)
        detail['tasks'] = heapq.nlargest(16, groups.values(), key=lambda row:row['count'])
        detail['tasks_scanned'] = min(len(tasks), 4096)
        detail['tasks_total'] = len(tasks)
        loop = asyncio.get_running_loop()
        for attribute, field in (('_ready', 'ready_callbacks'), ('_scheduled', 'scheduled_callbacks')):
            counts = {}
            handles = getattr(loop, attribute, ())
            for handle in itertools.islice(iter(handles), 4096):
                callback = getattr(handle, '_callback', None)
                code = getattr(callback, '__code__', None)
                loc = code_location(code.co_filename, code.co_firstlineno) if code is not None else None
                key = (loc['file'], loc['line']) if loc else ('unknown', 0)
                if key not in counts and len(counts) >= 64: continue
                counts[key] = counts.get(key, 0)+1
            detail[field] = [{'frames':[{'file':file, 'line':line}] if file!='unknown' else [], 'count':count}
                             for (file,line),count in heapq.nlargest(16, counts.items(), key=lambda row:row[1])]
            detail[field+'_scanned'] = min(len(handles),4096)
        return detail


def private_sessions(rows):
    """Strict allowlist at the disk boundary; drop free text and network identities."""
    result = []
    for row in rows[:16]:
        if not isinstance(row, dict): continue
        if any(not isinstance(row.get(k), str) or not re.fullmatch(r'[0-9a-f]{32}', row[k])
               for k in ('route_ref', 'session_ref')): continue
        if row.get('transport') not in ('tcp', 'udp') or row.get('phase') not in SESSION_PHASES: continue
        result.append({**{k: row[k] for k in ('route_ref', 'session_ref', 'transport', 'phase')},
                       **{k: v for k, v in row.items() if k in SESSION_NUMBERS and type(v) is int and 0 <= v <= 2**53-1}})
    return result


def private_memory_detail(value):
    """Second allowlist at the disk boundary, including all nested structures."""
    def numbers(row, keys):
        return {k:v for k,v in row.items() if k in keys and (v is None or type(v) is int and abs(v) <= 2**53-1)}
    def frames(rows):
        result = []
        for row in rows[:8]:
            name, line = row.get('file'), row.get('line')
            if (isinstance(name,str) and (name in ('agent.py','addresses.py') or re.fullmatch(r'python/[A-Za-z0-9_./-]{1,100}\.py',name))
                    and '..' not in name and type(line) is int and 0 < line < 1000000):
                result.append({'file':name,'line':line})
        return result
    result = numbers(value, {'trace_state','heap_skip_reason','heap_duration_ms','tasks_scanned','tasks_total',
                             'ready_callbacks_scanned','scheduled_callbacks_scanned'})
    for key in ('gc_counts','gc_collections'):
        result[key] = [v for v in value.get(key,[])[:3] if type(v) is int and 0 <= v <= 2**53-1]
    for key in ('heap_sites','tasks','ready_callbacks','scheduled_callbacks'):
        result[key] = []
        for row in value.get(key,[])[:16]:
            entry = {'frames':frames(row.get('frames',[])), **numbers(row, {'size_bytes','blocks','previous_size_bytes','size_delta_bytes','count'})}
            if key=='tasks':
                entry['sessions'] = [{k:ref[k] for k in ('route_ref','session_ref')}
                    for ref in row.get('sessions',[])[:16] if all(isinstance(ref.get(k),str) and re.fullmatch(r'[0-9a-f]{32}',ref[k]) for k in ('route_ref','session_ref'))]
            result[key].append(entry)
    return result


class DiagnosticLog:
    """Private daily JSONL: two 4 MiB segments/day, at most seven UTC dates."""
    MAX_BYTES = 4 * 1024 * 1024
    PREFIX = 'relay-'
    EVENTS = {'snapshot', 'memory_growth', 'memory_recovery', 'memory_pressure', 'memory_reclaimed', 'admission_rejected', 'memory_detail', 'private_transport_error'}
    REASONS = {'route_sessions', 'shared_sessions', 'live_memory', 'memory_budget', 'udp_memory_budget', 'udp_live_memory'}
    METRICS = {'pid', 'rss_bytes', 'rss_peak_bytes', 'threads', 'fd_count', 'child_count', 'child_rss_bytes',
               'child_rss_peak_bytes', 'host_total_bytes', 'host_available_bytes', 'cgroup_current_bytes',
               'cgroup_peak_bytes', 'cgroup_limit_bytes', 'tasks', 'tcp_sessions', 'udp_sessions', 'pending_udp',
               'pending_tls', 'routes', 'http_connections', 'session_budget_used', 'session_budget_limit',
               'session_memory_bytes', 'udp_buffer_bytes', 'udp_buffer_limit_bytes', 'headroom_bytes',
               'reclaims', 'reclaim_before_bytes', 'reclaim_after_bytes', 'reclaim_rss_before_bytes',
               'reclaim_rss_after_bytes', 'host_udp_receive_errors', 'host_udp_send_errors',
               'host_udp_in_errors', 'log_write_failures', 'python_traced_bytes', 'python_traced_peak_bytes',
               'python_trace_overhead_bytes', 'python_trace_state', 'python_allocated_blocks',
               'loop_ready_handles', 'loop_scheduled_handles', 'rss_anon_bytes', 'rss_file_bytes',
               'private_dirty_bytes', 'anonymous_bytes', 'swap_bytes', 'event_loop_lag_ms',
               'python_version_hex', 'openssl_version_number'}

    def __init__(self, state_dir, *, clock=time.time, max_bytes=None):
        self.folder = Path(state_dir) / 'diagnostics'
        self.clock = clock
        self.max_bytes = self.MAX_BYTES if max_bytes is None else min(max_bytes, self.MAX_BYTES)
        self.last_cleanup = None
        self.failures = 0

    def prune(self):
        if self.folder.is_symlink(): raise OSError('Unsafe diagnostics directory')
        if not self.folder.exists(): return
        today = datetime.fromtimestamp(self.clock(), timezone.utc).date()
        cutoff = today - timedelta(days=6)
        for path in self.folder.iterdir():
            match = re.fullmatch(re.escape(self.PREFIX)+r'(\d{4}-\d\d-\d\d)\.jsonl(?:\.1)?', path.name)
            if not match: continue
            try: day = datetime.strptime(match[1], '%Y-%m-%d').date()
            except ValueError: continue
            try:
                info = path.lstat()
                if stat.S_ISREG(info.st_mode) and (day < cutoff or day > today or info.st_size > self.max_bytes):
                    path.unlink()
            except FileNotFoundError: pass
        self.last_cleanup = self.clock()

    def write(self, event, metrics, rejections=None, sessions=None, detail=None, transport=None):
        if event not in self.EVENTS: return False
        now = self.clock()
        day = datetime.fromtimestamp(now, timezone.utc).strftime('%Y-%m-%d')
        values = {key: value for key, value in metrics.items() if key in self.METRICS and (type(value) is int or value is None)}
        counts = {key: value for key, value in (rejections or {}).items() if key in self.REASONS and type(value) is int and value > 0}
        record = {'schema': 1, 'time': datetime.fromtimestamp(now, timezone.utc).isoformat(), 'version': VERSION, 'event': event,
                  **values, **({'rejections': counts} if counts else {})}
        if sessions is not None:
            record.update(sessions=private_sessions(sessions), session_sample_limit=16)
        if detail is not None:
            record['detail'] = private_memory_detail(detail)
        if transport is not None and isinstance(transport, dict) and re.fullmatch(r'[0-9a-f]{32}', str(transport.get('ref', ''))):
            record['transport'] = {'ref': transport['ref'], 'errors': {key: count for key, count in transport.get('errors', {}).items()
                if key in PrivateTransport.ERRORS and type(count) is int and 0 < count <= 2**53}}
        data = (json.dumps(record, separators=(',', ':'), allow_nan=False) + '\n').encode()
        if len(data) > self.max_bytes: return False
        try:
            if self.folder.is_symlink(): raise OSError('Unsafe diagnostics directory')
            self.folder.mkdir(parents=True, mode=0o700, exist_ok=True)
            if self.last_cleanup is None or now-self.last_cleanup >= 60 or datetime.fromtimestamp(self.last_cleanup, timezone.utc).strftime('%Y-%m-%d') != day:
                self.prune()
            path = self.folder / (self.PREFIX + day + '.jsonl')
            if path.is_symlink(): raise OSError('Unsafe diagnostics file')
            if path.exists() and path.stat().st_size + len(data) > self.max_bytes:
                path.replace(path.with_name(path.name + '.1'))
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
            fd = os.open(path, flags, 0o600)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode): raise OSError('Unsafe diagnostics file')
                with os.fdopen(fd, 'ab') as stream:
                    fd = None
                    stream.write(data)
            finally:
                if fd is not None: os.close(fd)
            return True
        except (OSError, ValueError):
            self.failures += 1
            return False


class ForensicLog(DiagnosticLog):
    """Independent rotation prevents detailed records from evicting resource history."""
    PREFIX = 'memory-'


def diagnostic_memory(child_pids=(), proc=Path('/proc'), cgroups=Path('/sys/fs/cgroup')):
    """Numeric process/cgroup metrics only; no argv, environment or traffic."""
    def status(path):
        result = {}
        try:
            for line in path.read_text().splitlines():
                key, _, value = line.partition(':')
                if key in ('VmRSS', 'VmHWM', 'Threads', 'RssAnon', 'RssFile'):
                    result[key] = int(value.split()[0]) * (1 if key == 'Threads' else 1024)
        except (OSError, ValueError): pass
        return result
    own = status(proc/'self/status')
    result = {'pid': os.getpid(), 'rss_bytes': own.get('VmRSS'), 'rss_peak_bytes': own.get('VmHWM'), 'threads': own.get('Threads'),
              'python_version_hex': sys.hexversion, 'openssl_version_number':ssl.OPENSSL_VERSION_NUMBER}
    result.update(rss_anon_bytes=own.get('RssAnon'), rss_file_bytes=own.get('RssFile'))
    try:
        for line in (proc/'self/smaps_rollup').read_text().splitlines():
            key, _, value = line.partition(':')
            target = {'Private_Dirty':'private_dirty_bytes','Anonymous':'anonymous_bytes','Swap':'swap_bytes'}.get(key)
            if target: result[target] = int(value.split()[0])*1024
    except (OSError, ValueError): pass
    try: result['fd_count'] = sum(1 for _ in (proc/'self/fd').iterdir())
    except OSError: pass
    children = [status(proc/str(pid)/'status') for pid in child_pids if type(pid) is int and pid > 0]
    result.update(child_count=len(children), child_rss_bytes=sum(p.get('VmRSS', 0) for p in children),
                  child_rss_peak_bytes=sum(p.get('VmHWM', 0) for p in children))
    try:
        for line in (proc/'meminfo').read_text().splitlines():
            key, _, value = line.partition(':')
            if key in ('MemTotal', 'MemAvailable'):
                result['host_total_bytes' if key == 'MemTotal' else 'host_available_bytes'] = int(value.split()[0])*1024
    except (OSError, ValueError): pass
    try:
        rows = [line.split()[1:] for line in (proc/'net/snmp').read_text().splitlines() if line.startswith('Udp:')]
        udp = dict(zip(rows[0], map(int, rows[1])))
        for source, key in (('RcvbufErrors', 'host_udp_receive_errors'), ('SndbufErrors', 'host_udp_send_errors'), ('InErrors', 'host_udp_in_errors')):
            if source in udp: result[key] = udp[source]
    except (OSError, ValueError, IndexError): pass
    try:
        groups = (proc/'self/cgroup').read_text().splitlines()
        unified = next((line.split(':', 2)[2] for line in groups if line.startswith('0::')), None)
        group = unified if unified is not None else next(line.split(':', 2)[2] for line in groups if 'memory' in line.split(':', 2)[1].split(','))
        base = cgroups.resolve() if unified is not None else (cgroups/'memory').resolve()
        folder = (base/group.lstrip('/')).resolve()
        if folder.is_relative_to(base):
            files = ('memory.current', 'memory.peak', 'memory.max') if unified is not None else ('memory.usage_in_bytes', 'memory.max_usage_in_bytes', 'memory.limit_in_bytes')
            for name, key in zip(files, ('cgroup_current_bytes', 'cgroup_peak_bytes', 'cgroup_limit_bytes')):
                try:
                    value = (folder/name).read_text().strip()
                    result[key] = int(value) if value.isdigit() else None
                except (OSError, ValueError): pass
    except (OSError, ValueError, StopIteration): pass
    return result


def udp_receive_snapshot(records, proc=Path('/proc/net'), stat=os.fstat):
    """Worker-only procfs read. Retain counts for selected sockets, never peers."""
    def inode(sock):
        try: return stat(sock.fileno()).st_ino
        except (AttributeError, OSError, TypeError, ValueError): return None
    selected = [(inode(listener), total, [inode(sock) for sock in upstream])
                for listener, total, upstream in records]
    wanted = {value for listener, _, upstream in selected for value in [listener, *upstream] if value}
    drops, scanned = {}, 0
    for name in ('udp', 'udp6'):
        try:
            with (proc/name).open() as stream:
                next(stream, None)
                for line in stream:
                    scanned += 1
                    if scanned > 8192: break
                    fields = line.split()
                    try:
                        if len(fields) < 13: continue
                        identity, count = int(fields[9]), int(fields[-1])
                        if identity in wanted and count >= 0: drops[identity] = count
                    except ValueError: continue
        except OSError: pass
        if scanned > 8192: break
    at = time.time()
    result = []
    for listener, total, upstream in selected:
        observed = [drops[value] for value in upstream if value in drops]
        listener_count = drops.get(listener)
        result.append({'available': listener_count is not None or bool(observed), 'checked_at': at,
                       'scope': 'socket_lifetime', 'listener_dropped_packets': listener_count,
                       'upstream_dropped_packets': sum(observed) if len(observed) == total else None,
                       'sampled_upstream_dropped_packets': sum(observed) if observed or total == 0 else None,
                       'upstream_sockets_observed': len(observed), 'upstream_sockets_total': total,
                       'complete': listener_count is not None and len(observed) == total})
    return result


async def observe_udp_receives(routes, proc=Path('/proc/net')):
    routes = [route for route in routes[:64] if route.config.get('transport') == 'udp' and not route.closed]
    if not routes: return
    upstream = [[] for _ in routes]
    iterators = [iter(route.sessions.values()) for route in routes]
    # Observe all listeners first, then share remaining slots between routes.
    remaining = 128 - len(routes)
    while remaining and iterators:
        active = False
        for index, iterator in enumerate(iterators):
            session = next(iterator, None)
            if session is not None:
                upstream[index].append(session.receive_socket)
                remaining -= 1; active = True
                if not remaining: break
        if not active: break
    records = [(route.receive_socket, len(route.sessions), sockets) for route, sockets in zip(routes, upstream)]
    observations = await asyncio.to_thread(udp_receive_snapshot, records, proc)
    for route, observation in zip(routes, observations):
        if not route.closed: route.udp_receive_observation = observation


class RelayDiagnostics:
    """Sample every five seconds; aggregate failures and rate-limit event writes."""
    def __init__(self, state_dir, *, clock=time.monotonic, sample=diagnostic_memory, log=None):
        self.clock, self.sample = clock, sample
        self.log = log if log is not None else DiagnosticLog(state_dir)
        self.forensic_log = ForensicLog(state_dir)
        self.sampled_at = self.snapshot_at = None
        self.last_events, self.rejections = {}, {}
        self.previous_memory = {}
        self.previous_reclaims = 0
        self.metrics = {}
        self.pressured = False
        self.closed_sessions = deque(maxlen=16)
        self.forensics = MemoryForensics(clock=clock)
        self.expected_tick = None

    def closed(self, row):
        self.closed_sessions.append(row)

    async def tick(self, agent):
        now = self.clock()
        lag = max(0, int((now-self.expected_tick)*1000)) if self.expected_tick is not None else 0
        self.expected_tick = now+1
        if self.sampled_at is not None and now-self.sampled_at < 5: return
        self.sampled_at = now
        budget = agent.session_budget
        for key, count in budget.rejections.items():
            self.rejections[key] = self.rejections.get(key, 0) + count
        budget.rejections.clear()
        children = [p.pid for p in agent.private_transport.processes.values() if p.returncode is None]
        self.metrics = self.sample(children)
        routes = list(agent.routes.values())
        await observe_udp_receives(routes)
        self.metrics.update(routes=len(routes), http_connections=agent.http_connections,
                            tasks=len(asyncio.all_tasks()), tcp_sessions=sum(len(r.slots) for r in routes if r.config['transport']=='tcp'),
                            udp_sessions=sum(len(r.slots) for r in routes if r.config['transport']=='udp'),
                            pending_udp=sum(len(r.pending) for r in routes),
                            pending_tls=sum(slot.cost > 512*1024 for r in routes for slot in r.slots),
                            session_budget_used=budget.used, session_budget_limit=budget.limit,
                            session_memory_bytes=budget.memory_used, udp_buffer_bytes=agent.buffer_budget.used,
                            udp_buffer_limit_bytes=agent.buffer_budget.limit, headroom_bytes=budget.pressure.remaining,
                            reclaims=budget.pressure.reclaims, reclaim_before_bytes=budget.pressure.reclaim_before,
                            reclaim_after_bytes=budget.pressure.reclaim_after,
                            reclaim_rss_before_bytes=budget.pressure.reclaim_rss_before,
                            reclaim_rss_after_bytes=budget.pressure.reclaim_rss_after, log_write_failures=self.log.failures+self.forensic_log.failures,
                            event_loop_lag_ms=lag)
        # Keep the existing resource log alive even if heap inspection fails.
        detail = None
        try: detail = await self.forensics.collect(self.metrics, routes)
        except Exception: self.log.failures += 1
        self.expected_tick = self.clock()+1
        events = []
        if self.snapshot_at is None or now-self.snapshot_at >= 60:
            events.append('snapshot'); self.snapshot_at = now
        memory = {k:self.metrics[k] for k in ('rss_bytes', 'cgroup_current_bytes', 'child_rss_bytes') if type(self.metrics.get(k)) is int}
        if any(value-self.previous_memory.get(key, value) >= 64*1048576 for key, value in memory.items()):
            events.append('memory_growth'); self.previous_memory = memory
        elif any(self.previous_memory.get(key, value)-value >= 64*1048576 for key, value in memory.items()):
            events.append('memory_recovery'); self.previous_memory = memory
        elif not self.previous_memory: self.previous_memory = memory
        pressured = budget.pressure.remaining is not None and budget.pressure.remaining < 8*1048576
        if pressured and not self.pressured: events.append('memory_pressure')
        self.pressured = pressured
        if budget.pressure.reclaims != self.previous_reclaims:
            events.append('memory_reclaimed'); self.previous_reclaims = budget.pressure.reclaims
        if self.rejections: events.append('admission_rejected')
        if not events and detail is None: return
        # Keep the largest observed buffers, bounded independently of connection count.
        import heapq
        active = heapq.nlargest(16, (slot.diagnostic() for route in routes for slot in route.slots),
                               key=lambda row: sum(row.get(k, 0) for k in SESSION_NUMBERS if 'buffer' in k))
        closed = list(self.closed_sessions)
        sampled = (active + closed)[:16] if len(active) < 16 else active
        wrote = False
        if detail is not None:
            self.forensic_log.write('memory_detail', self.metrics, sessions=sampled, detail=detail)
            self.metrics['log_write_failures'] = self.log.failures+self.forensic_log.failures
        for event in events:
            if now-self.last_events.get(event, -float('inf')) < (60 if event=='memory_reclaimed' else 15): continue
            if self.log.write(event, self.metrics, self.rejections if event=='admission_rejected' else None, sessions=sampled):
                wrote = True
                self.last_events[event] = now
                if event=='admission_rejected': self.rejections.clear()
        if wrote:
            logged_closed = {r['session_ref'] for r in sampled if r['phase'] == 'closed'}
            self.closed_sessions = deque((r for r in self.closed_sessions if r['session_ref'] not in logged_closed), maxlen=16)


def available_memory(proc=Path('/proc'), cgroups=Path('/sys/fs/cgroup')):
    """Total RAM constrained by this cgroup and its parents, not transient free RAM."""
    total = 1024 * 1024 * 1024
    try:
        line = next(line for line in (proc/'meminfo').read_text().splitlines() if line.startswith('MemTotal:'))
        total = int(line.split()[1]) * 1024
    except (OSError, ValueError, StopIteration): pass
    base = cgroups
    folders = [base]
    try:
        group = next(line.split(':', 2)[2] for line in (proc/'self/cgroup').read_text().splitlines() if line.startswith('0::'))
        folder = (base/group.lstrip('/')).resolve()
        while folder.is_relative_to(base.resolve()):
            folders.append(folder)
            if folder == base.resolve(): break
            folder = folder.parent
    except (OSError, StopIteration): pass
    for folder in folders:
        try:
            value = (folder/'memory.max').read_text().strip()
            if value != 'max': total = min(total, int(value))
        except (OSError, ValueError): pass
    try:
        group = next(line.split(':', 2)[2] for line in (proc/'self/cgroup').read_text().splitlines() if 'memory' in line.split(':', 2)[1].split(','))
        base = (cgroups/'memory').resolve();folder = (base/group.lstrip('/')).resolve()
        while folder.is_relative_to(base):
            try: total = min(total, int((folder/'memory.limit_in_bytes').read_text()))
            except (OSError, ValueError): pass
            if folder == base: break
            folder = folder.parent
    except (OSError, StopIteration): pass
    return total


def resource_limits(value=None, *, memory=None, descriptors=None):
    value = {} if value is None else value
    ranges = {'udp_budget_mib': (0, 65536), 'max_sessions': (0, 65536),
              'max_sessions_per_route': (0, 65536), 'tcp_idle_seconds': (30, 86400),
              'udp_idle_seconds': (10, 3600), 'tcp_connect_seconds': (1, 120),
              'tcp_drain_seconds': (1, 300), 'statistics_reset_seconds': (0, 2592000)}
    if not isinstance(value, dict) or set(value)-set(ranges): raise RelayError('Invalid resource settings')
    for key, number in value.items():
        low, high = ranges[key]
        if type(number) is not int or not low <= number <= high or key == 'statistics_reset_seconds' and 0 < number < 300 or key == 'udp_budget_mib' and 0 < number < 32:
            raise RelayError('Invalid resource setting: '+key)
    memory = available_memory() if memory is None else memory
    if descriptors is None:
        try:
            import resource
            descriptors = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
            if descriptors == resource.RLIM_INFINITY: descriptors = 131072
        except ImportError: descriptors = 131072
    usable = memory-max(128 * 1024 * 1024, memory//8)
    if usable < 32*1048576: raise RelayError('Insufficient memory for Relay and the OS reserve')
    udp_mib = value.get('udp_budget_mib') or max(32, min(65536, usable*2//3//1048576))
    if udp_mib*1048576 > usable: raise RelayError('UDP budget exceeds available server memory')
    capacity = min(65536, max(1, (descriptors-256)//2), max(128, (usable-udp_mib*1048576)//65536))
    sessions = value.get('max_sessions') or capacity
    if sessions > capacity: raise RelayError('Session limit exceeds available server resources')
    per_route = value.get('max_sessions_per_route') or sessions
    if per_route > sessions: raise RelayError('Route session limit exceeds the shared limit')
    return {'udp_budget_mib': udp_mib, 'max_sessions': sessions, 'max_sessions_per_route': per_route,
            'memory_budget_bytes': usable,
            **{key: value.get(key, default) for key, default in (
                ('tcp_idle_seconds', 300), ('udp_idle_seconds', 60), ('tcp_connect_seconds', 10),
                ('tcp_drain_seconds', 30), ('statistics_reset_seconds', 86400))}}


def memory_headroom(proc=Path('/proc'), cgroups=Path('/sys/fs/cgroup')):
    """Live host/cgroup room, including other services and retained native heaps."""
    candidates = []
    try:
        values = {line.split(':', 1)[0]: int(line.split()[1]) * 1024
                  for line in (proc/'meminfo').read_text().splitlines()
                  if line.startswith(('MemTotal:', 'MemAvailable:'))}
        reserve = max(64*1048576, min(512*1048576, values['MemTotal']//8))
        candidates.append(max(0, values['MemAvailable']-reserve))
    except (OSError, ValueError, KeyError): pass
    try:
        group = next(line.split(':', 2)[2] for line in (proc/'self/cgroup').read_text().splitlines() if line.startswith('0::'))
        base = cgroups.resolve(); folder = (base/group.lstrip('/')).resolve()
        while folder.is_relative_to(base):
            try:
                limit = (folder/'memory.max').read_text().strip()
                if limit != 'max':
                    limit = int(limit); used = int((folder/'memory.current').read_text())
                    candidates.append(max(0, limit-used-max(16*1048576, min(64*1048576, limit//8))))
            except (OSError, ValueError): pass
            if folder == base: break
            folder = folder.parent
    except (OSError, ValueError, StopIteration): pass
    try:
        group = next(line.split(':', 2)[2] for line in (proc/'self/cgroup').read_text().splitlines() if 'memory' in line.split(':', 2)[1].split(','))
        base = (cgroups/'memory').resolve(); folder = (base/group.lstrip('/')).resolve()
        while folder.is_relative_to(base):
            try:
                limit = int((folder/'memory.limit_in_bytes').read_text()); used = int((folder/'memory.usage_in_bytes').read_text())
                candidates.append(max(0, limit-used-max(16*1048576, min(64*1048576, limit//8))))
            except (OSError, ValueError): pass
            if folder == base: break
            folder = folder.parent
    except (OSError, ValueError, StopIteration): pass
    return min(candidates) if candidates else None


_NATIVE_TRIM = None


def reclaim_idle_memory():
    """Return unreachable TLS/native buffers without closing live streams."""
    def rss():
        try: return int(Path('/proc/self/statm').read_text().split()[1])*os.sysconf('SC_PAGE_SIZE')
        except (OSError, ValueError, IndexError, AttributeError): return None
    before = rss()
    import gc
    gc.collect()
    if platform.system() != 'Linux': return {'before':before, 'after':rss()}
    global _NATIVE_TRIM
    if _NATIVE_TRIM is None:
        try:
            import ctypes
            _NATIVE_TRIM = ctypes.CDLL(None).malloc_trim
            _NATIVE_TRIM.argtypes = [ctypes.c_size_t]
            _NATIVE_TRIM.restype = ctypes.c_int
        except (OSError, AttributeError): _NATIVE_TRIM = False
    if _NATIVE_TRIM: _NATIVE_TRIM(0)
    return {'before':before, 'after':rss()}


class MemoryPressure:
    """Charge admissions between live samples; closing is not RSS release."""
    def __init__(self, sample=memory_headroom, clock=time.monotonic, reclaim=reclaim_idle_memory):
        self.sample, self.clock, self.reclaim = sample, clock, reclaim
        self.sampled_at, self.remaining = None, None
        self.reclaimed_at = None
        self.reclaims = 0
        self.reclaim_before = self.reclaim_after = None
        self.reclaim_rss_before = self.reclaim_rss_after = None

    def available(self):
        now = self.clock()
        if self.sampled_at is None or now-self.sampled_at >= .1:
            self.remaining = self.sample()
            self.sampled_at = now
            if self.remaining is not None and self.remaining < 8*1048576 and (self.reclaimed_at is None or now-self.reclaimed_at >= 1):
                self.reclaimed_at = now
                self.reclaim_before = self.remaining
                released = self.reclaim()
                if isinstance(released, dict):
                    self.reclaim_rss_before = released.get('before')
                    self.reclaim_rss_after = released.get('after')
                self.remaining = self.sample()
                self.reclaim_after = self.remaining
                self.reclaims += 1
        return self.remaining

    def fits(self, cost):
        available = self.available()
        return available is None or cost <= available

    def charge(self, cost):
        if self.remaining is not None: self.remaining = max(0, self.remaining-cost)


class RecentCounters:
    """Sixty one-second aggregate buckets. No peer addresses or flow identities."""
    def __init__(self):
        self.started = time.monotonic()
        self.buckets = deque(maxlen=60)

    def add(self, key, code=None):
        second = int(time.monotonic())
        if not self.buckets or self.buckets[-1]['second'] != second:
            self.buckets.append({'second': second, 'errors': 0, 'dropped_packets': 0, 'new_sessions': 0, 'error_counts': {}})
        bucket = self.buckets[-1];bucket[key] += 1
        if code: bucket['error_counts'][code] = bucket['error_counts'].get(code, 0)+1

    def snapshot(self):
        now = time.monotonic()
        result = {'seconds': min(60, max(0, int(now-self.started))), 'errors': 0,
                  'dropped_packets': 0, 'new_sessions': 0, 'error_counts': {}}
        for row in self.buckets:
            if row['second'] <= int(now)-60: continue
            for key in ('errors', 'dropped_packets', 'new_sessions'): result[key] += row[key]
            for key, count in row['error_counts'].items(): result['error_counts'][key] = result['error_counts'].get(key, 0)+count
        return result


class SessionBudget:
    def __init__(self, limit, memory_limit=None, udp_buffers=None, pressure=None):
        self.limit, self.used = limit, 0
        self.memory_limit, self.memory_used = memory_limit, 0
        self.udp_buffers = udp_buffers
        self.pressure = pressure or MemoryPressure()
        self.rejections = {}

    def reject(self, reason):
        self.rejections[reason] = self.rejections.get(reason, 0) + 1
        return False

    def fits(self, cost):
        if self.used >= self.limit: return self.reject('shared_sessions')
        if not self.pressure.fits(cost): return self.reject('live_memory')
        if self.memory_limit is None: return True
        if self.memory_used + cost + self.udp_buffers.used > self.memory_limit:
            self.udp_buffers.rebalance()
        if self.memory_used + cost + self.udp_buffers.used > self.memory_limit:
            return self.reject('memory_budget')
        return True


class SessionSlot:
    def __init__(self, route):
        self.route = route
        self.reference = secrets.token_hex(16)
        self.started = time.monotonic()
        self.phase = 'admitted'
        self.sent = self.received = 0
        self.streams = None
        self.tasks = None
        # Kernel UDP receives are accounted separately, by their actual size.
        # TCP must leave room for both directions' readers, pumps and writers.
        self.cost = route.session_cost()
        route.session_budget.pressure.charge(self.cost)
        route.session_budget.used += 1
        route.session_budget.memory_used += self.cost
        route.slots.add(self)

    def diagnostic(self):
        result = {'route_ref': self.route.diagnostic_ref, 'session_ref': self.reference,
                  'transport': self.route.config['transport'], 'phase': self.phase,
                  'age_seconds': max(0, int(time.monotonic()-self.started)),
                  'sent_bytes': self.sent, 'received_bytes': self.received, 'reserved_bytes': self.cost}
        if self.streams:
            reader, writer, incoming, upstream = self.streams
            for name, stream in (('client', reader), ('upstream', incoming)):
                if stream is not None:
                    result[name+'_read_buffer_bytes'] = len(getattr(stream, '_buffer', b''))
                    error_method = getattr(stream, 'exception', None)
                    if callable(error_method):
                        error = error_method()
                        result[name+'_read_error_code'] = (0 if error is None else 1 if isinstance(error,(TimeoutError, asyncio.TimeoutError))
                            else 2 if isinstance(error,ConnectionError) else 3 if isinstance(error,OSError) else 4)
                        trace = error.__traceback__ if error is not None else None
                        depth = 0
                        while trace is not None and depth < 64:
                            depth += 1; trace = trace.tb_next
                        result[name+'_read_error_traceback_frames'] = depth
            for name, stream in (('client', writer), ('upstream', upstream)):
                if stream is not None:
                    transport = getattr(stream, 'transport', None)
                    if transport is not None:
                        try: result[name+'_write_buffer_bytes'] = max(0, transport.get_write_buffer_size())
                        except (AttributeError, OSError, RuntimeError): pass
                        result[name+'_transport_closing'] = int(transport.is_closing()) if hasattr(transport,'is_closing') else 0
                        result[name+'_transport_read_paused'] = int(getattr(transport,'_paused',False))
                        protocol = getattr(transport, '_ssl_protocol', None)
                        if protocol is not None:
                            for field in ('incoming','outgoing'):
                                bio = getattr(protocol,'_'+field,None)
                                if bio is not None: result[name+'_tls_'+field+'_bytes'] = bio.pending
                            result[name+'_tls_backlog_bytes'] = max(0,getattr(protocol,'_write_buffer_size',0))
                            result[name+'_tls_backlog_items'] = len(getattr(protocol,'_write_backlog',()))
                            result[name+'_tls_read_buffer_bytes'] = len(getattr(protocol,'_ssl_buffer',b''))
                            for source, field in (('_state','tls_state'),('_app_state','tls_app_state')):
                                value = getattr(getattr(protocol,source,None),'value',None)
                                if type(value) is int: result[name+'_'+field] = max(0,value)
                            for source, field in (('_ssl_reading_paused','tls_reading_paused'),('_ssl_writing_paused','tls_writing_paused')):
                                value = getattr(protocol,source,None)
                                if type(value) is bool: result[name+'_'+field] = int(value)
        return result

    def release(self):
        if self in self.route.slots:
            self.phase = 'closed'
            if self.route.diagnostic_closed is not None:
                try: self.route.diagnostic_closed(self.diagnostic())
                except Exception: pass  # Telemetry cannot interfere with releasing a slot.
            self.streams = None
            self.tasks = None
            self.route.slots.remove(self)
            self.route.session_budget.used -= 1
            self.route.session_budget.memory_used -= self.cost

    def authenticated(self):
        if self in self.route.slots and self.cost > 512*1024:
            self.route.session_budget.memory_used -= self.cost-512*1024
            self.cost = 512*1024


class UDPReceiveBudget:
    """Bound aggregate kernel receive allocations, including Linux's doubling."""
    def __init__(self, limit=512 * 1024 * 1024):
        self.limit, self.used = limit, 0
        self.allocations = {}
        self.session_buffer = UDP_RECEIVE_BUFFER
        self.headroom = lambda: self.limit
        self.pressure = None
        self.record_rejection = lambda reason: None

    def reserve(self, sock, desired=UDP_RECEIVE_BUFFER, *, shared=False):
        if sock in self.allocations:
            raise ValueError('UDP socket already reserved')
        remaining = min(self.limit, self.headroom()) - self.used
        required = 2 * desired
        if remaining < required:
            self.record_rejection('udp_memory_budget')
            raise OSError('UDP receive buffer budget exhausted')
        if self.pressure and not self.pressure.fits(required):
            self.record_rejection('udp_live_memory')
            raise OSError('UDP receive buffer live memory reserve exhausted')
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, desired)
        actual = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        if actual < desired * (2 if sys.platform.startswith('linux') else 1):
            self.record_rejection('udp_memory_budget')
            raise OSError('Kernel UDP receive limit is below the burst buffer requirement')
        if actual > remaining:
            self.record_rejection('udp_memory_budget')
            raise OSError('UDP receive buffer budget exhausted')
        self.used += actual
        self.allocations[sock] = (actual, shared)
        if self.pressure: self.pressure.charge(actual)
        return actual

    def rebalance(self):
        # Preserve live burst capacity; refuse new allocations instead.
        return

    def allocated(self, sock):
        return self.allocations.get(sock, (0, False))[0]

    def release(self, sock):
        self.used -= self.allocations.pop(sock, (0, False))[0]
        if not any(not shared for _, shared in self.allocations.values()):
            self.session_buffer = UDP_RECEIVE_BUFFER


UDP_BUFFERS = UDPReceiveBudget()


class RelayError(ValueError):
    def __init__(self, detail, status=422):
        super().__init__(detail)
        self.status = status


class IdleClose(Exception):
    """The configured inactivity limit expired; no transfer failure is implied."""


class WriteTimeout(Exception):
    pass


def atomic_json(path, value):
    path = Path(path)
    fd, temporary = tempfile.mkstemp(prefix='.relay-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(value, stream, ensure_ascii=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def validate_route(route_id, body, own_ips=()):
    if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}', route_id):
        raise RelayError('Invalid route id')
    if not isinstance(body, dict) or set(body) - {'transport', 'listen_port', 'target_ip', 'target_port', 'auth', 'source_ip'} or not {'transport', 'listen_port', 'target_ip', 'target_port'} <= set(body):
        raise RelayError('Expected transport, listen_port, target_ip and target_port only')
    if 'source_ip' in body:
        try: route_source(body['source_ip'])
        except SecurityError as exc: raise RelayError(str(exc), exc.status) from None
    if 'auth' in body:
        try: authentication(body['auth'])
        except SecurityError as exc: raise RelayError(str(exc), exc.status) from None
        if body['transport'] != 'tcp': raise RelayError('TLS CONNECT ingress requires TCP')
    if body['transport'] not in ('tcp', 'udp'):
        raise RelayError('Transport must be tcp or udp')
    for key, low, high in [('listen_port', PORT_MIN, PORT_MAX), ('target_port', 1, 65535)]:
        if type(body[key]) is not int or not low <= body[key] <= high:
            raise RelayError(f'{key} must be an integer between {low} and {high}')
    try:
        address = ipaddress.ip_address(body['target_ip'])
    except (ValueError, TypeError):
        raise RelayError('target_ip must be a public IP literal; hostnames are not accepted')
    if not address.is_global or address.is_multicast or address.is_unspecified or address.is_loopback:
        raise RelayError('Private, local, multicast and reserved targets are forbidden')
    if getattr(address, 'ipv4_mapped', None) or address.version != 4:
        raise RelayError('This API version supports IPv4 targets only')
    if str(address) in own_ips:
        raise RelayError('The relay itself cannot be a target')
    return {'id': route_id, **body, 'target_ip': str(address)}


UDP_WRITE_LIMIT = 262144
UDP_WRITE_PEER_LIMIT = 65536
# Include small-packet objects and even a one-packet peer deque in admission.
UDP_WRITE_OVERHEAD = 1024
UDP_WRITE_SECONDS = .1


def fix_datagram_accounting(transport):
    """Repair CPython gh-135444 on this Agent-owned selector UDP transport.

    A drained transport can retain header bytes in its reported buffer size,
    preventing resume_writing forever. Only clear that accounting after the
    actual packet deque is empty. Fixed runtimes and other transports keep
    their existing behavior; the Python installation is never modified.
    """
    original = getattr(transport, '_sendto_ready', None)
    if (getattr(transport, '_relay_datagram_accounting', False)
            or not callable(original) or not isinstance(getattr(transport, '_buffer', None), deque)):
        return

    def ready():
        original()
        if not transport.is_closing() and not transport._buffer and transport.get_write_buffer_size():
            transport._buffer_size = 0
            transport._maybe_resume_protocol()

    transport._sendto_ready = ready
    transport._relay_datagram_accounting = True


class UDPWriteQueue:
    """Bound waiting memory and age; alternate peers on a shared UDP socket.

    Let asyncio retain at most one submitted datagram while its socket blocks.
    Keep the remaining packets here, where they can expire and be accounted.
    This is overload isolation, not a bandwidth or delivery guarantee.
    """
    def __init__(self, route, transport, direction, sent=None, clock=time.monotonic):
        self.route, self.transport, self.direction = route, transport, direction
        self.sent, self.clock = sent, clock
        self.queues, self.sizes, self.ready = {}, {}, deque()
        self.inflight = 0
        self.prepaid = False
        self.timer = self.continuation = None
        self.next_expiry = None
        self.closed = self.draining = False
        fix_datagram_accounting(transport)
        transport.set_write_buffer_limits(high=0, low=0)

    def release(self, cost):
        self.route.udp_write_bytes -= cost
        self.route.session_budget.memory_used -= cost

    def drop(self, reason='peer_limit', *, expired=False, memory=False):
        reason = 'expired' if expired else 'memory_limit' if memory else reason
        self.route.failure('udp_buffer_full', dropped=True)
        self.route.udp_write_drop_reasons[reason] += 1
        self.route.udp_write_drops[self.direction] += 1
        self.route.udp_write_expired += int(expired)
        self.route.udp_write_memory_drops += int(memory)

    def send(self, data, peer=None):
        if self.closed or self.route.closed: return False
        cost = len(data) + UDP_WRITE_OVERHEAD
        if (self.route.udp_write_reserve and not self.route.udp_write_loan
                and not self.queues and not self.inflight and not self.transport.get_write_buffer_size()
                and len(data) <= UDP_WRITE_PEER_LIMIT and self.route.udp_write_bytes + cost <= UDP_WRITE_LIMIT):
            self.route.udp_write_loan = True
            self.write(data, peer, cost, prepaid=True)
            return True
        if self.next_expiry is not None: self.expire()
        projected = self.route.udp_write_bytes + cost
        if projected > UDP_WRITE_LIMIT:
            self.drop('route_limit'); return False
        if self.sizes.get(peer, 0) + len(data) > UDP_WRITE_PEER_LIMIT:
            # A sole queued peer can borrow idle route capacity for a burst.
            # Keep one ordinary share free for another peer/direction, and
            # stop borrowing as soon as another recipient is waiting.
            if len(self.queues) > 1 or projected > UDP_WRITE_LIMIT - UDP_WRITE_PEER_LIMIT:
                self.drop(); return False
        pool = self.route.session_budget
        if (pool.memory_limit is not None and pool.memory_used + cost + getattr(pool.udp_buffers, 'used', 0) > pool.memory_limit
                or not pool.pressure.fits(cost)):
            self.drop(memory=True); return False
        pool.pressure.charge(cost)
        pool.memory_used += cost
        self.route.udp_write_bytes += cost
        self.route.udp_write_peak = max(self.route.udp_write_peak, self.route.udp_write_bytes)
        if not self.queues and not self.inflight and not self.transport.get_write_buffer_size():
            self.write(data, peer, cost)
            return True
        if peer not in self.queues:
            self.queues[peer] = deque(); self.ready.append(peer)
        at = self.clock()
        self.queues[peer].append((data, at, cost))
        if self.next_expiry is None: self.next_expiry = at + UDP_WRITE_SECONDS
        self.sizes[peer] = self.sizes.get(peer, 0) + len(data)
        self.flush()
        return True

    def write(self, data, peer, cost, *, prepaid=False):
        accepted = False
        try:
            self.transport.sendto(data, peer) if peer is not None else self.transport.sendto(data)
            accepted = True
        except OSError as error:
            self.route.socket_error(error, self.direction)
        finally:
            if self.transport.get_write_buffer_size():
                self.inflight += cost
                if prepaid:
                    self.prepaid = True
                    self.route.udp_write_bytes += cost
                    self.route.udp_write_peak = max(self.route.udp_write_peak, self.route.udp_write_bytes)
            elif prepaid: self.route.udp_write_loan = False
            else: self.release(cost)
        if accepted and self.sent: self.sent(data, peer)

    def expire(self):
        now = self.clock()
        if self.next_expiry is None or now < self.next_expiry: return
        for peer, queue in list(self.queues.items()):
            while queue and now - queue[0][1] >= UDP_WRITE_SECONDS:
                data, _, cost = queue.popleft()
                self.sizes[peer] -= len(data)
                self.release(cost); self.drop(expired=True)
            if not queue:
                del self.queues[peer]; del self.sizes[peer]
        self.ready = deque(peer for peer in self.ready if peer in self.queues)
        self.next_expiry = min((queue[0][1] + UDP_WRITE_SECONDS for queue in self.queues.values()), default=None)

    def resume(self):
        if self.closed: return
        # A spurious callback must not uncharge a still retained datagram.
        if self.transport.get_write_buffer_size(): return
        self.release_inflight()
        self.flush()

    def release_inflight(self):
        if self.prepaid:
            self.route.udp_write_bytes -= self.inflight
            self.route.udp_write_loan = self.prepaid = False
        else: self.release(self.inflight)
        self.inflight = 0

    def flush(self):
        if self.closed or self.draining: return
        self.draining = True
        try:
            self.expire()
            count = 0
            while self.ready and not self.transport.get_write_buffer_size() and count < 32:
                peer = self.ready.popleft(); queue = self.queues[peer]
                data, _, cost = queue.popleft(); self.sizes[peer] -= len(data)
                if queue: self.ready.append(peer)
                else: del self.queues[peer]; del self.sizes[peer]
                self.write(data, peer, cost)
                count += 1
            if self.ready:
                loop = asyncio.get_running_loop()
                if not self.transport.get_write_buffer_size():
                    if self.continuation is None: self.continuation = loop.call_soon(self.continue_flush)
                elif self.timer is None:
                    self.timer = loop.call_later(max(0, self.next_expiry - self.clock()), self.expire_flush)
            else:
                self.next_expiry = None
                if self.timer: self.timer.cancel(); self.timer = None
        finally:
            self.draining = False

    def continue_flush(self):
        self.continuation = None
        self.flush()

    def expire_flush(self):
        self.timer = None
        self.flush()

    def discard(self, peer):
        for _, _, cost in self.queues.pop(peer, ()):
            self.release(cost)
        self.sizes.pop(peer, None)
        self.ready = deque(item for item in self.ready if item != peer)

    def close(self):
        if self.closed: return
        self.closed = True
        if self.timer: self.timer.cancel()
        if self.continuation: self.continuation.cancel()
        for peer in list(self.queues): self.discard(peer)
        self.release_inflight()


class UpstreamUDP(asyncio.DatagramProtocol):
    def __init__(self, route, client, slot=None):
        self.route, self.client, self.transport = route, client, None
        self.slot = slot
        self.touched = time.monotonic()
        self.awaiting_since = None
        self.receive_socket = None
        self.buffer_error = None
        self.closed_future = None
        self.writer = None

    def release_buffer(self):
        self.route.buffer_budget.release(self.receive_socket)
        self.receive_socket = None

    @property
    def receive_buffer_bytes(self):
        return self.route.buffer_budget.allocated(self.receive_socket)

    def connection_lost(self, _exc):
        if self.writer: self.writer.close()
        if self.route.writer and self.route.sessions.get(self.client) is self:
            self.route.writer.discard(self.client)
        self.release_buffer()
        if self.slot: self.slot.release()
        if self.route.sessions.get(self.client) is self:
            del self.route.sessions[self.client]
        if self.closed_future is not None and not self.closed_future.done():
            self.closed_future.set_result(None)

    def connection_made(self, transport):
        self.transport = transport
        self.writer = UDPWriteQueue(self.route, transport, 'to_upstream', self.packet_sent)
        self.closed_future = asyncio.get_running_loop().create_future()
        try:
            self.receive_socket = transport.get_extra_info('socket')
            self.route.buffer_budget.reserve(self.receive_socket)
        except OSError as exc:
            self.buffer_error = exc
            transport.close()

    def datagram_received(self, data, _addr):
        self.touched = time.monotonic()
        self.awaiting_since = None
        if not self.route.closed: self.route.writer.send(data, self.client)

    def packet_sent(self, data, _peer):
        self.route.sent += len(data)
        if self.slot: self.slot.sent += len(data)
        self.route.sent_packets += 1
        self.route.last_sent_at = int(time.time())
        if self.awaiting_since is None: self.awaiting_since = time.monotonic()

    def pause_writing(self): pass

    def resume_writing(self):
        if self.writer: self.writer.resume()

    def error_received(self, exc):
        self.route.socket_error(exc, 'to_upstream')


class RelayRoute(asyncio.DatagramProtocol):
    def __init__(self, config, listen_host='0.0.0.0', limits=None, session_budget=None, buffer_budget=None):
        self.config, self.listen_host = config, listen_host
        self.diagnostic_ref = secrets.token_hex(16)
        self.diagnostic_closed = None
        self.limits = limits or {}
        self.session_budget = session_budget or SessionBudget(65536)
        self.slots = set()
        self.recent = RecentCounters()
        self.last_reset = time.monotonic()
        self.statistics_since = int(time.time())
        self.server = self.transport = None
        self.sessions, self.pending = {}, {}
        self.tasks, self.writers = set(), set()
        self.sent = self.received = self.errors = 0
        self.idle_closes = self.authentication_rejections = 0
        self.connect_failures = self.connect_retry_at = self.backoff_rejections = 0
        self.tls_context = None
        self.sent_packets = self.received_packets = self.dropped_packets = 0
        self.error_counts = {}
        self.last_error = self.last_error_at = None
        self.last_sent_at = self.last_received_at = None
        self.tcp_waiting = {}
        self.closed = False
        self.buffer_budget = buffer_budget or UDP_BUFFERS
        self.receive_socket = None
        self.closed_future = None
        self.writer = None
        self.udp_write_bytes = self.udp_write_peak = 0
        self.udp_write_reserve = 0
        self.udp_write_loan = False
        self.udp_write_drops = {'to_client': 0, 'to_upstream': 0}
        self.udp_write_drop_reasons = dict.fromkeys(('peer_limit', 'route_limit', 'memory_limit', 'expired'), 0)
        self.udp_write_expired = self.udp_write_memory_drops = 0
        self.udp_write_errors = {'to_client': 0, 'to_upstream': 0}
        self.udp_socket_errors = {}
        self.udp_receive_observation = {'available': False, 'checked_at': None, 'complete': False}

    def failure(self, code, *, dropped=False):
        self.reset_statistics_if_due()
        self.errors += 1
        self.recent.add('errors', code)
        self.error_counts[code] = self.error_counts.get(code, 0) + 1
        self.last_error, self.last_error_at = code, int(time.time())
        if dropped:
            self.dropped_packets += 1
            self.recent.add('dropped_packets')

    def reset_statistics_if_due(self):
        period = self.limits.get('statistics_reset_seconds', 86400)
        if period and time.monotonic()-self.last_reset >= period:
            self.errors = self.dropped_packets = 0
            self.idle_closes = self.authentication_rejections = self.backoff_rejections = 0
            self.error_counts.clear()
            self.last_error = self.last_error_at = None
            self.last_reset = time.monotonic()
            self.statistics_since = int(time.time())
            self.udp_write_peak = self.udp_write_bytes
            self.udp_write_drops = {'to_client': 0, 'to_upstream': 0}
            self.udp_write_drop_reasons = dict.fromkeys(('peer_limit', 'route_limit', 'memory_limit', 'expired'), 0)
            self.udp_write_expired = self.udp_write_memory_drops = 0
            self.udp_write_errors = {'to_client': 0, 'to_upstream': 0}
            self.udp_socket_errors = {}

    def session_cost(self):
        if self.config.get('transport') == 'udp': return 65536
        # Reserve native SSL buffers while the peer remains unauthenticated.
        # Established streams return to the shared TCP budget after admission.
        return 2*1048576 if self.config.get('auth') else 512*1024

    def reserve_udp_write(self):
        """One shared maximum datagram: no per-packet memory probe when writable.

        Under pressure keep the per-packet admission path instead. The reserve
        is never a reason to reject a smaller packet or evict an active session.
        """
        if self.udp_write_reserve: return True
        pool = self.session_budget
        cost = UDP_WRITE_PEER_LIMIT + UDP_WRITE_OVERHEAD
        if (pool.memory_limit is not None and pool.memory_used + cost + getattr(pool.udp_buffers, 'used', 0) > pool.memory_limit
                or not pool.pressure.fits(cost)): return False
        pool.pressure.charge(cost); pool.memory_used += cost
        self.udp_write_reserve = cost
        return True

    def release_udp_write(self):
        self.session_budget.memory_used -= self.udp_write_reserve
        self.udp_write_reserve = 0

    def admit(self):
        cost = self.session_cost()
        if self.closed: return None
        if len(self.slots) >= self.limits.get('max_sessions_per_route', MAX_SESSIONS):
            self.session_budget.reject('route_sessions')
            return None
        if not self.session_budget.fits(cost): return None
        self.recent.add('new_sessions')
        return SessionSlot(self)

    def packet_received(self):
        self.received_packets += 1
        self.last_received_at = int(time.time())

    def socket_error(self, error, direction):
        self.failure(udp_error(error, 'udp_listener_error' if direction == 'to_client' else 'udp_upstream_error'))
        self.udp_write_errors[direction] += 1
        kind = {errno.ENOBUFS: 'no_buffer', errno.ECONNREFUSED: 'refused',
                errno.EMSGSIZE: 'message_too_large', errno.ENETUNREACH: 'unreachable',
                errno.EHOSTUNREACH: 'unreachable'}.get(getattr(error, 'errno', None), 'other')
        self.udp_socket_errors[kind] = self.udp_socket_errors.get(kind, 0) + 1

    def error_received(self, error): self.socket_error(error, 'to_client')

    async def start(self):
        # Exclusive reservation; do not share a port with an existing protocol.
        ipv6 = ':' in self.listen_host
        sock = socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_STREAM if self.config['transport'] == 'tcp' else socket.SOCK_DGRAM)
        if ipv6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        elif self.config['transport'] == 'tcp':
            # Rebind after restart despite TIME_WAIT; no SO_REUSEPORT or shared listener.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            if self.config['transport'] == 'udp':
                self.receive_socket = sock
                self.buffer_budget.reserve(sock, shared=True)
            sock.bind((self.listen_host, self.config['listen_port']))
            sock.setblocking(False)
            if self.config['transport'] == 'tcp':
                sock.listen(128)
                self.server = await asyncio.start_server(self.tcp_client, sock=sock)
            else:
                await asyncio.get_running_loop().create_datagram_endpoint(lambda: self, sock=sock)
                self.reserve_udp_write()
                self.track(self.expire_sessions())
        except BaseException:
            if self.writer: self.writer.close()
            self.release_udp_write()
            sock.close()
            self.release_buffer()
            raise

    def release_buffer(self):
        self.buffer_budget.release(self.receive_socket)
        self.receive_socket = None

    @property
    def receive_buffer_bytes(self):
        return self.buffer_budget.allocated(self.receive_socket)

    def connection_lost(self, _exc):
        if self.writer: self.writer.close()
        self.release_buffer()
        if self.closed_future is not None and not self.closed_future.done():
            self.closed_future.set_result(None)

    def track(self, coroutine):
        task = asyncio.create_task(coroutine)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return task

    async def tcp_client(self, reader, writer):
        peer = writer.get_extra_info('peername')
        if not route_permits_peer(self.config, peer[0] if peer else None):
            self.failure('source_rejected')
            writer.close()
            return
        slot = self.admit()
        if slot is None:
            if not self.closed: self.failure('session_limit')
            writer.close()
            return
        task = asyncio.current_task()
        self.tasks.add(task)
        self.writers.add(writer)
        upstream = None
        pumps = []
        phase = 'tcp_connect'
        slot.phase = 'connecting'
        slot.streams = (reader, writer, None, None)
        try:
            if self.config.get('auth'):
                slot.phase = 'authenticating'
                try:
                    await writer.start_tls(self.tls_context, ssl_handshake_timeout=5)
                    await connect_request(reader, writer, self.config)
                    slot.authenticated()
                    slot.phase = 'connecting'
                except (SecurityError, OSError, TimeoutError, asyncio.TimeoutError, ConnectionError):
                    self.authentication_rejections += 1
                    return
            if time.monotonic() < self.connect_retry_at:
                self.backoff_rejections += 1
                return
            incoming, upstream = await self.connect_upstream()
            slot.streams = (reader, writer, incoming, upstream)
            slot.phase = 'transferring'
            self.writers.add(upstream)
            phase = 'tcp_transfer'
            if self.config.get('auth'):
                writer.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
                try: await asyncio.wait_for(writer.drain(), self.limits.get('tcp_drain_seconds', 30))
                except (TimeoutError, asyncio.TimeoutError): raise WriteTimeout() from None
            last_activity = time.monotonic()

            async def pump(source, destination, direction):
                nonlocal last_activity
                while True:
                    remaining = max(0.001, self.limits.get('tcp_idle_seconds', TCP_IDLE_TIMEOUT) - (time.monotonic() - last_activity))
                    try:
                        data = await asyncio.wait_for(source.read(65536), remaining)
                    except (TimeoutError, asyncio.TimeoutError):
                        # A transport may cache TimeoutError (e.g. TLS shutdown).
                        # It is terminal, unlike our wait_for inactivity deadline.
                        # Retrying would re-raise the same exception and retain an
                        # ever-growing traceback/Task chain until the idle limit.
                        if source.exception() is not None:
                            raise
                        if time.monotonic() - last_activity >= self.limits.get('tcp_idle_seconds', TCP_IDLE_TIMEOUT):
                            raise IdleClose() from None
                        continue  # The opposite direction is still transferring.
                    if not data:
                        if destination.can_write_eof():
                            destination.write_eof()
                        else:
                            destination.close()  # TLS has no half-close; deliver close_notify promptly.
                        return
                    last_activity = time.monotonic()
                    destination.write(data)
                    try:
                        await asyncio.wait_for(destination.drain(), self.limits.get('tcp_drain_seconds', 30))
                    except (TimeoutError, asyncio.TimeoutError):
                        raise WriteTimeout() from None
                    if direction == 'sent':
                        slot.sent += len(data)
                        self.sent += len(data)
                        self.last_sent_at = int(time.time())
                        self.tcp_waiting.setdefault(task, time.monotonic())
                    else:
                        slot.received += len(data)
                        self.received += len(data)
                        self.last_received_at = int(time.time())
                        self.tcp_waiting.pop(task, None)

            pumps = [asyncio.create_task(pump(reader, upstream, 'sent')), asyncio.create_task(pump(incoming, writer, 'received'))]
            slot.tasks = (task, *pumps)
            # Preserve half-close: a client can finish its request before the response.
            await asyncio.gather(*pumps)
        except IdleClose:
            self.idle_closes += 1
        except WriteTimeout:
            self.failure('tcp_write_timeout')
        except (OSError, TimeoutError, asyncio.TimeoutError) as exc:
            self.failure(phase + ('_timeout' if isinstance(exc, (TimeoutError, asyncio.TimeoutError)) else '_error'))
        finally:
            for item in pumps: item.cancel()
            if pumps: await asyncio.gather(*pumps, return_exceptions=True)
            for item in (writer, upstream):
                if item is not None:
                    self.writers.discard(item)
                    item.close()
            self.tasks.discard(task)
            self.tcp_waiting.pop(task, None)
            slot.release()

    async def connect_upstream(self):
        # Only retry the TCP handshake. No application bytes have been sent.
        loop = asyncio.get_running_loop()
        budget = self.limits.get('tcp_connect_seconds', 10)
        deadline = loop.time() + budget
        try:
            for attempt in range(2):
                try:
                    result = await asyncio.wait_for(asyncio.open_connection(self.config['target_ip'], self.config['target_port']),
                                                    max(.001, (deadline-loop.time()) / (2-attempt)))
                    self.connect_failures = self.connect_retry_at = 0
                    return result
                except (OSError, TimeoutError, asyncio.TimeoutError):
                    if attempt or loop.time() >= deadline: raise
                    await asyncio.sleep(min(.1, max(0, (deadline-loop.time()) / 10)))
        except (OSError, TimeoutError, asyncio.TimeoutError):
            self.connect_failures = min(10, self.connect_failures + 1)
            if self.connect_failures >= 3:
                self.connect_retry_at = time.monotonic() + min(30, 2 ** (self.connect_failures-3))
            raise

    def connection_made(self, transport):
        self.transport = transport
        self.writer = UDPWriteQueue(self, transport, 'to_client', self.reply_sent)
        self.closed_future = asyncio.get_running_loop().create_future()

    def reply_sent(self, data, peer):
        self.received += len(data)
        session = self.sessions.get(peer)
        if session and session.slot: session.slot.received += len(data)
        self.packet_received()

    def pause_writing(self): pass

    def resume_writing(self):
        if self.writer: self.writer.resume()

    def datagram_received(self, data, client):
        if self.closed: return
        if not route_permits_peer(self.config, client[0]):
            self.failure('source_rejected', dropped=True)
            return
        if client not in self.sessions and (len(self.sessions) + len(self.pending) >= self.limits.get('max_sessions_per_route', MAX_SESSIONS) or self.session_budget.used >= self.session_budget.limit):
            self.expire_idle_sessions()
        session = self.sessions.get(client)
        if session:
            session.touched = time.monotonic()
            session.writer.send(data)
        elif client in self.pending:
            if len(self.pending[client]) < 8 and sum(map(len, self.pending[client])) + len(data) <= 65536: self.pending[client].append(data)
            else: self.failure('udp_pending_full', dropped=True)
        else:
            slot = self.admit()
            if slot is None:
                self.failure('session_limit', dropped=True)
            else:
                self.pending[client] = [data]
                self.track(self.new_udp_session(client, slot))

    async def new_udp_session(self, client, slot=None):
        slot = slot or self.admit()
        if slot is None:
            self.pending.pop(client, None)
            self.failure('session_limit', dropped=True)
            return
        session = UpstreamUDP(self, client, slot)
        retained = False
        try:
            _transport, session = await asyncio.get_running_loop().create_datagram_endpoint(
                lambda: session, remote_addr=(self.config['target_ip'], self.config['target_port']), family=socket.AF_INET)
            if session.buffer_error:
                self.failure('udp_receive_buffer_unavailable', dropped=True)
                return
            if self.closed:
                session.transport.close()
                return
            self.sessions[client] = session
            slot.phase = 'transferring'
            retained = True
            for data in self.pending[client]:
                session.writer.send(data)
        except OSError:
            self.failure('udp_session_error')
        finally:
            if not retained and session.transport is not None:
                session.transport.close()
            if not retained: slot.release()
            self.pending.pop(client, None)

    async def expire_sessions(self):
        while not self.closed:
            await asyncio.sleep(10)
            self.expire_idle_sessions()

    def expire_idle_sessions(self):
        now = time.monotonic()
        for client, session in list(self.sessions.items()):
            if now - session.touched > self.limits.get('udp_idle_seconds', UDP_SESSION_IDLE_TIMEOUT):
                if session.writer: session.writer.close()
                if self.writer: self.writer.discard(client)
                del self.sessions[client]
                # Expired UDP sessions have no stream to drain. Closing can
                # otherwise wait indefinitely for one blocked socket datagram.
                session.transport.abort()

    async def close(self):
        self.closed = True
        if self.writer: self.writer.close()
        for session in self.sessions.values():
            if session.writer: session.writer.close()
        self.release_udp_write()
        if self.server:
            self.server.close()
        if self.transport: self.transport.abort()
        sessions = list(self.sessions.values())
        for session in sessions: session.transport.abort()
        # Explicit route retirement already cancels its streams. Abort transports
        # before waiting: newer asyncio servers also wait for accepted clients,
        # and a silent TLS peer must not hold retirement for close_notify.
        for writer in list(self.writers): writer.transport.abort()
        tasks = list(self.tasks)
        for task in tasks: task.cancel()
        if tasks: await asyncio.gather(*tasks, return_exceptions=True)
        if self.server: await self.server.wait_closed()
        closed = [getattr(item, 'closed_future', None) for item in (self, *sessions)]
        if any(closed): await asyncio.gather(*(future for future in closed if future is not None))
        self.sessions.clear()
        self.pending.clear()
        for slot in list(self.slots): slot.release()

    def status(self):
        self.reset_statistics_if_due()
        now = time.monotonic()
        waiting = list(self.tcp_waiting.values()) + [item.awaiting_since for item in self.sessions.values() if getattr(item, 'awaiting_since', None) is not None]
        unanswered = sum(now - value >= 5 for value in waiting)
        return_state = 'no_return' if unanswered else 'waiting' if waiting else 'flowing' if self.last_received_at and time.time() - self.last_received_at < 30 else 'idle'
        return {**public_route(self.config), 'state': 'listening', 'sent_bytes': self.sent, 'received_bytes': self.received,
                'sessions': len(self.slots), 'errors': self.errors,
                'target_verified': False,
                'diagnostics': {'sent_packets': self.sent_packets, 'received_packets': self.received_packets,
                    'route_ref': self.diagnostic_ref,
                    'session_refs': sorted(slot.reference for slot in self.slots)[:16],
                    'interval': self.recent.snapshot(), 'statistics_since': self.statistics_since,
                    'tcp_idle_closes': self.idle_closes, 'authentication_rejections': self.authentication_rejections,
                    'upstream_backoff_seconds': max(0, int(self.connect_retry_at-time.monotonic()+.999)),
                    'backoff_rejections': self.backoff_rejections,
                    'session_budget_used': self.session_budget.used, 'session_budget_limit': self.session_budget.limit,
                    'route_session_limit': self.limits.get('max_sessions_per_route', MAX_SESSIONS),
                    'udp_receive_buffer_bytes': self.receive_buffer_bytes,
                    'udp_receive_allocated_bytes': self.receive_buffer_bytes + sum(getattr(item, 'receive_buffer_bytes', 0) for item in self.sessions.values()),
                    'udp_receive_budget_bytes': self.buffer_budget.limit,
                    'udp_receive_budget_used_bytes': self.buffer_budget.used,
                    'udp_send_queue_bytes': self.udp_write_bytes, 'udp_send_queue_peak_bytes': self.udp_write_peak,
                    'udp_send_reserved_bytes': self.udp_write_reserve,
                    'udp_send_drops_to_client': self.udp_write_drops['to_client'],
                    'udp_send_drops_to_upstream': self.udp_write_drops['to_upstream'],
                    'udp_send_drop_reasons': dict(self.udp_write_drop_reasons),
                    'udp_send_expired_packets': self.udp_write_expired,
                    'udp_send_memory_drops': self.udp_write_memory_drops,
                    'udp_send_errors_to_client': self.udp_write_errors['to_client'],
                    'udp_send_errors_to_upstream': self.udp_write_errors['to_upstream'],
                    'udp_socket_error_counts': dict(self.udp_socket_errors),
                    'udp_receive_kernel': dict(self.udp_receive_observation),
                    'return_state': return_state, 'no_return_sessions': unanswered,
                    'dropped_packets': self.dropped_packets, 'error_counts': dict(self.error_counts),
                    'last_error': self.last_error, 'last_error_at': self.last_error_at,
                    'last_sent_at': self.last_sent_at, 'last_received_at': self.last_received_at}}


MAGIC = b'RLY2'
COUNT = 100
SIZE = 1200
MEASUREMENT_SIZES = [256, 768, 1200, 1400]


def packet(identity, key, sequence, packet_sizes=None):
    body = MAGIC + bytes.fromhex(identity) + struct.pack('!H', sequence)
    body += bytes((packet_sizes or [SIZE])[sequence % len(packet_sizes or [SIZE])] - 32 - len(body))
    return body + hmac.digest(bytes.fromhex(key), body, 'sha256')


def sequence(data, identity, key, packet_sizes=None):
    if len(data) < 54 or data[:20] != MAGIC + bytes.fromhex(identity): return None
    if not hmac.compare_digest(data[-32:], hmac.digest(bytes.fromhex(key), data[:-32], 'sha256')): return None
    number = struct.unpack('!H', data[20:22])[0]
    sizes = packet_sizes or [SIZE]
    return number if number < COUNT and len(data) == sizes[number % len(sizes)] else None


class Replies(asyncio.DatagramProtocol):
    def __init__(self, owner): self.owner = owner
    def datagram_received(self, data, _address): self.owner.reply(data)
    def error_received(self, error): self.owner.socket_error(error)


class Measurement(asyncio.DatagramProtocol):
    def __init__(self, identity, settings):
        self.id, self.settings = identity, settings
        self.key = settings['key']
        self.deadline = time.monotonic() + settings['ttl_seconds']
        self.ingress, self.forwarded, self.returned, self.egress = set(), set(), set(), set()
        self.clients, self.started = {}, {}
        self.rtts = []
        self.rtt_samples = []
        self.socket_error_counts = {}
        self.local_drops = self.socket_errors = 0
        self.transport = self.upstream = None
        self.closed = False

    def connection_made(self, transport): self.transport = transport
    def socket_error(self, error):
        self.socket_errors += 1
        code = 'message_too_large' if getattr(error, 'errno', None) == errno.EMSGSIZE else 'network_unreachable' if getattr(error, 'errno', None) in (errno.ENETUNREACH, errno.EHOSTUNREACH) else 'socket_error'
        self.socket_error_counts[code] = self.socket_error_counts.get(code, 0) + 1

    def error_received(self, error): self.socket_error(error)

    async def start(self, listen_host, ports):
        loop = asyncio.get_running_loop()
        for port in ports:
            sock = socket.socket(socket.AF_INET6 if ':' in listen_host else socket.AF_INET, socket.SOCK_DGRAM)
            try:
                if ':' in listen_host: sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                sock.bind((listen_host, port)); sock.setblocking(False)
                await loop.create_datagram_endpoint(lambda: self, sock=sock)
                self.port = port
                break
            except OSError: sock.close()
        else: raise OSError('No diagnostic port available')
        try:
            self.upstream, _ = await loop.create_datagram_endpoint(lambda: Replies(self),
                remote_addr=(self.settings['target_ip'], self.settings['target_port']), family=socket.AF_INET)
        except BaseException:
            self.close(); raise
        loop.call_later(settings_ttl(self), self.close)

    def datagram_received(self, data, client):
        if self.closed or time.monotonic() >= self.deadline: return
        number = sequence(data, self.id, self.key, self.settings.get('packet_sizes'))
        if number is None or number in self.ingress: return
        self.ingress.add(number)
        self.clients[number] = client
        if self.upstream.get_write_buffer_size() >= 262144:
            self.local_drops += 1; return
        self.started[number] = time.monotonic()
        try: self.upstream.sendto(data)
        except OSError as error:
            self.socket_error(error); self.local_drops += 1; return
        self.forwarded.add(number)

    def reply(self, data):
        if self.closed or time.monotonic() >= self.deadline: return
        number = sequence(data, self.id, self.key, self.settings.get('packet_sizes'))
        if number is None or number not in self.forwarded or number in self.returned: return
        self.returned.add(number)
        self.rtts.append(round((time.monotonic() - self.started[number]) * 1000, 2))
        self.rtt_samples.append({'sequence': number, 'milliseconds': self.rtts[-1]})
        if self.transport.get_write_buffer_size() >= 262144:
            self.local_drops += 1; return
        try: self.transport.sendto(data, self.clients[number])
        except OSError as error:
            self.socket_error(error); self.local_drops += 1; return
        self.egress.add(number)

    def close(self):
        self.closed = True
        for transport in (self.transport, self.upstream):
            if transport: transport.close()
        self.clients.clear()
        self.key = ''
        self.settings.pop('key', None)

    def status(self):
        return {'id': self.id, 'route_id': self.settings['route_id'], 'listen_port': self.port,
            'state': 'expired' if self.closed else 'active', 'packet_count': COUNT, 'packet_size': SIZE,
            'received_sequences': sorted(self.ingress), 'forwarded_sequences': sorted(self.forwarded),
            'returned_sequences': sorted(self.returned), 'sent_sequences': sorted(self.egress),
            'local_drops': self.local_drops, 'socket_errors': self.socket_errors,
            'upstream_rtt_ms': round(sum(self.rtts) / len(self.rtts), 2) if self.rtts else None,
            **({'packet_sizes': self.settings['packet_sizes'], 'rtt_samples': self.rtt_samples,
                'socket_error_counts': dict(self.socket_error_counts)} if self.settings.get('packet_sizes') else {})}


def settings_ttl(item): return max(0.1, item.deadline - time.monotonic())


def validate_measurement(identity, body, own_ips):
    if not re.fullmatch(r'[0-9a-f]{32}', identity) or not isinstance(body, dict) or set(body) - {'packet_sizes'} != {'route_id', 'target_ip', 'target_port', 'key', 'ttl_seconds'}:
        raise ValueError('Invalid measurement')
    if 'packet_sizes' in body and (body['packet_sizes'] != MEASUREMENT_SIZES or any(type(size) is not int for size in body['packet_sizes'])):
        raise ValueError('Invalid measurement sizes')
    if not isinstance(body['target_ip'], str) or not isinstance(body['route_id'], str) or not isinstance(body['key'], str):
        raise ValueError('Invalid measurement field types')
    address = ipaddress.ip_address(body['target_ip'])
    if address.version != 4 or not address.is_global or address.is_multicast or str(address) in own_ips:
        raise ValueError('Invalid measurement target')
    if type(body['target_port']) is not int or not 1024 <= body['target_port'] <= 65535 or type(body['ttl_seconds']) is not int or not 10 <= body['ttl_seconds'] <= 1200:
        raise ValueError('Invalid measurement limits')
    if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}', str(body['route_id'])) or not re.fullmatch(r'[0-9a-f]{64}', str(body['key'])):
        raise ValueError('Invalid measurement identity')
    return {**body, 'target_ip': str(address)}


class PrivateTransport:
    """Opt-in immutable QUIC generations. Never log flows, identities or keys."""
    VERSION = '1.14.4'
    ERRORS = {'authentication_failed', 'backhaul_timeout', 'network_unreachable', 'destination_refused',
              'certificate_error', 'remote_cancel', 'runtime_error', 'record_too_large'}
    DIGESTS = {
        'amd64': '699a1b510aa4396b2176d32d1181920399ebf1e267835da6f3b598d0f7c24968',
        'arm64': '436441f76ee2f7fe21b5b2d426d3cb261a480455a704865789ad533e4273ec26',
    }

    def __init__(self, agent):
        self.agent = agent
        self.root = agent.state_dir / 'private-transport'
        self.tasks, self.processes = {}, {}
        self.observed = {}
        self.error_log = DiagnosticLog(agent.state_dir)
        self.runtime_lock = asyncio.Lock()

    def records(self):
        if not self.root.exists(): return {}
        return {path.parent.name: json.loads(path.read_text()) for path in self.root.glob('*/request.json')
                if re.fullmatch(r'[0-9a-f]{32}', path.parent.name)}

    def ports(self):
        return sorted({value['listen_port'] for value in self.records().values()})

    def status(self, identity):
        folder = self.root / identity
        if self.retired(identity): return {'generation': identity, 'state': 'absent'}
        if not (folder/'request.json').exists(): raise RelayError('Protected transport not found', 404)
        value = json.loads((folder/'request.json').read_text())
        status = json.loads((folder/'status.json').read_text()) if (folder/'status.json').exists() else {'state': 'preparing'}
        return {'generation': identity, 'transport': 'hysteria2', 'listen_port': value['listen_port'],
                'state': status['state'] if self.agent.enabled else 'disabled',
                'error': status.get('error') if self.agent.enabled else None, 'restarts': status.get('restarts', 0),
                'diagnostics': {**self.observed.get(identity, {'available': False}), 'ref': self.diagnostic_ref(identity),
                                'scope': 'process_observation; not lifetime totals or end-to-end availability'}}

    def diagnostic_ref(self, identity):
        return hmac.new(bytes.fromhex(self.agent.settings()['token_sha256']),
                        ('private-transport:' + identity).encode(), hashlib.sha256).hexdigest()[:32]

    async def consume_errors(self, identity, stream):
        # Child output never reaches journald or a public status verbatim.
        # Bounded chunks also handle a hostile/partial line without readline's
        # buffer-limit exception killing the drain and blocking the child.
        state = self.observed.setdefault(identity, {'available': True, 'since': time.time(), 'errors': {}})
        pending, buffer, dropping, last = {}, b'', False, time.monotonic()
        def flush():
            nonlocal last
            if pending:
                self.error_log.write('private_transport_error', {},
                    transport={'ref': self.diagnostic_ref(identity), 'errors': pending})
                pending.clear()
            last = time.monotonic()
        def count(code):
            state['errors'][code] = min(2**53, state['errors'].get(code, 0) + 1)
            pending[code] = min(2**53, pending.get(code, 0) + 1)
            state['last_error_at'] = time.time()
        try:
            while True:
                try: chunk = await asyncio.wait_for(stream.read(4096), 5)
                except asyncio.TimeoutError:
                    flush(); continue
                if not chunk: break
                for part in chunk.splitlines(keepends=True):
                    if not dropping: buffer += part
                    if len(buffer) > 8192:
                        count('record_too_large'); buffer = b''; dropping = True
                    if not part.endswith(b'\n'): continue
                    if not dropping:
                        message = buffer.decode('utf-8', 'replace').lower()
                        pairs = [('authentication', 'authentication_failed'), ('timeout', 'backhaul_timeout'),
                                 ('network is unreachable', 'network_unreachable'), ('connection refused', 'destination_refused'),
                                 ('certificate', 'certificate_error'), ('canceled by remote', 'remote_cancel')]
                        code = next((code for needle, code in pairs if needle in message), None)
                        if code or 'error' in message: count(code or 'runtime_error')
                    buffer, dropping = b'', False
                if time.monotonic() - last >= 5: flush()
        finally:
            flush()
            state['available'] = False

    def validate(self, identity, value):
        required = {'schema', 'transport', 'generation', 'relay_ip', 'listen_port', 'ingress_password',
                    'ingress_certificate', 'ingress_private_key', 'origin_ip', 'origin_port',
                    'origin_password', 'origin_certificate', 'targets', 'bandwidth_mbps'}
        if not isinstance(value, dict) or set(value) != required or type(value['schema']) is not int or value['schema'] != 1 or value['transport'] != 'hysteria2' or value['generation'] != identity:
            raise RelayError('Invalid protected transport profile')
        for key in ('relay_ip', 'origin_ip'):
            if not isinstance(value[key], str): raise RelayError('Invalid protected transport address')
            try: address = ipaddress.ip_address(value[key])
            except ValueError: raise RelayError('Invalid protected transport address') from None
            if address.version != 4 or not address.is_global or address.is_multicast: raise RelayError('Invalid protected transport address')
        if value['relay_ip'] not in self.agent.settings()['own_ips'] or value['origin_ip'] in self.agent.settings()['own_ips']:
            raise RelayError('Protected transport address does not belong to this side')
        if type(value['listen_port']) is not int or not PORT_MIN <= value['listen_port'] <= PORT_MAX or type(value['origin_port']) is not int or not 1024 <= value['origin_port'] <= 65535:
            raise RelayError('Invalid protected transport port')
        if type(value['bandwidth_mbps']) is not int or not 1 <= value['bandwidth_mbps'] <= 10000:
            raise RelayError('Invalid protected transport bandwidth')
        for key in ('ingress_password', 'origin_password'):
            if not isinstance(value[key], str) or not re.fullmatch(r'[A-Za-z0-9_-]{40,128}', value[key]): raise RelayError('Invalid protected transport key')
        for key in ('ingress_certificate', 'origin_certificate', 'ingress_private_key'):
            if not isinstance(value[key], str) or not 64 <= len(value[key]) <= 16384: raise RelayError('Invalid protected transport certificate')
        allowed = {(row['target_ip'], row['target_port'], row['transport']) for row in self.agent.configs()}
        if not isinstance(value['targets'], list) or not 1 <= len(value['targets']) <= 128: raise RelayError('Explicit protected destinations required')
        for row in value['targets']:
            if not isinstance(row, dict) or set(row) != {'ip', 'port', 'network'} or type(row['port']) is not int or not isinstance(row['ip'], str) or row['network'] not in ('tcp', 'udp'):
                raise RelayError('Invalid protected destination')
            try: address = ipaddress.ip_address(row['ip'])
            except ValueError: raise RelayError('Invalid protected destination') from None
            if address.version != 4 or not address.is_global or address.is_multicast or not 1 <= row['port'] <= 65535:
                raise RelayError('Invalid protected destination')
            # The authenticated controller may approve its own public services
            # (including temporary nonce peers). Other endpoints must already
            # belong to explicit Relay routes; never allow private/metadata IPs.
            if row['ip'] != value['origin_ip'] and (row['ip'], row['port'], row['network']) not in allowed:
                raise RelayError('Destination has no approved Relay route')
            if (row['ip'], row['port']) == (value['origin_ip'], value['origin_port']): raise RelayError('Protected transport loop')
        return value

    def binary(self):
        architecture = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
        if architecture not in self.DIGESTS: raise RuntimeError('unsupported_architecture')
        folder = self.root/'runtime'; folder.mkdir(parents=True, mode=0o700, exist_ok=True)
        binary, receipt = folder/'sing-box', folder/'digest.json'
        if binary.is_file() and receipt.is_file():
            saved = json.loads(receipt.read_text())
            if saved.get('version') == self.VERSION and saved.get('archive_sha256') == self.DIGESTS[architecture] and hashlib.sha256(binary.read_bytes()).hexdigest() == saved.get('binary_sha256'):
                return binary
        name = f'sing-box-{self.VERSION}-linux-{architecture}'
        url = f'https://github.com/SagerNet/sing-box/releases/download/v{self.VERSION}/{name}.tar.gz'
        with tempfile.TemporaryDirectory(dir=folder) as temporary:
            archive = Path(temporary)/'runtime.tar.gz';digest = hashlib.sha256();size = 0
            with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'relay-runtime'}), timeout=30) as response, archive.open('wb') as stream:
                while chunk := response.read(65536):
                    size += len(chunk)
                    if size > 64 * 1024 * 1024: raise RuntimeError('runtime_size_limit')
                    digest.update(chunk);stream.write(chunk)
            if digest.hexdigest() != self.DIGESTS[architecture]: raise RuntimeError('runtime_digest_mismatch')
            with tarfile.open(archive, 'r:gz') as source:
                item = source.getmember(name+'/sing-box')
                if not item.isfile() or item.size > 192 * 1024 * 1024: raise RuntimeError('runtime_member_invalid')
                body = source.extractfile(item).read()
            candidate = Path(temporary)/'sing-box';candidate.write_bytes(body);candidate.chmod(0o700)
            os.replace(candidate, binary)
            atomic_json(receipt, {'version': self.VERSION, 'archive_sha256': digest.hexdigest(), 'binary_sha256': hashlib.sha256(body).hexdigest()})
        return binary

    def config(self, value, folder):
        incoming = {'type': 'hysteria2', 'tag': 'edge', 'listen': value['relay_ip'], 'listen_port': value['listen_port'],
                    'users': [{'password': value['ingress_password']}], 'up_mbps': value['bandwidth_mbps'], 'down_mbps': value['bandwidth_mbps'],
                    'tls': {'enabled': True, 'alpn': ['h3'], 'certificate_path': str(folder/'ingress.crt'), 'key_path': str(folder/'ingress.key')}}
        outgoing = {'type': 'hysteria2', 'tag': 'backhaul', 'server': value['origin_ip'], 'server_port': value['origin_port'],
                    'inet4_bind_address': value['relay_ip'],
                    'password': value['origin_password'], 'up_mbps': value['bandwidth_mbps'], 'down_mbps': value['bandwidth_mbps'],
                    'tls': {'enabled': True, 'server_name': value['origin_ip'], 'certificate_path': str(folder/'origin.crt')}}
        rules = [{'inbound': ['edge'], 'ip_cidr': [row['ip']+'/32'], 'port': [row['port']], 'network': row['network'],
                  'action': 'route', 'outbound': 'backhaul'} for row in value['targets']]
        return {'log': {'level': 'warn', 'disabled': False}, 'inbounds': [incoming], 'outbounds': [outgoing], 'route': {'rules': rules+[{'action': 'reject', 'method': 'drop'}]}}

    async def launch(self, identity):
        folder = self.root/identity
        try:
            value = json.loads((folder/'request.json').read_text())
            for name, field in [('ingress.crt', 'ingress_certificate'), ('ingress.key', 'ingress_private_key'), ('origin.crt', 'origin_certificate')]:
                path = folder/name;path.write_text(value[field]);path.chmod(0o600)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(folder/'ingress.crt', folder/'ingress.key')
            ssl.create_default_context(cafile=str(folder/'origin.crt'))
            atomic_json(folder/'config.json', self.config(value, folder))
            async with self.runtime_lock:
                binary = await asyncio.to_thread(self.binary)
            environment = dict(os.environ)  # Let Go use the available Relay CPUs/cgroup quota.
            check = await asyncio.create_subprocess_exec(str(binary), 'check', '-c', str(folder/'config.json'), stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL, env=environment)
            self.processes[identity] = check
            if await check.wait(): raise RuntimeError('runtime_config_invalid')
            self.processes.pop(identity, None)
            for attempt in range(3):
                process = await asyncio.create_subprocess_exec(str(binary), 'run', '-c', str(folder/'config.json'), stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, env=environment)
                self.processes[identity] = process
                self.observed.setdefault(identity, {'available': True, 'since': time.time(), 'errors': {}})['available'] = True
                reader = asyncio.create_task(self.consume_errors(identity, process.stdout))
                try:
                    await asyncio.sleep(.5)
                    if process.returncode is None:
                        atomic_json(folder/'status.json', {'state': 'listening', 'restarts': attempt})
                    await process.wait()
                    await reader
                finally:
                    reader.cancel()
                    await asyncio.gather(reader, return_exceptions=True)
                if identity not in self.tasks: return
                atomic_json(folder/'status.json', {'state': 'preparing', 'restarts': attempt+1})
                await asyncio.sleep(2 ** attempt)
            raise RuntimeError('runtime_stopped')
        except asyncio.CancelledError:
            raise
        except Exception:
            # Native errors may contain endpoint/user metadata. Do not publish
            # them, or start a plaintext fallback, even when preparation fails.
            atomic_json(folder/'status.json', {'state': 'failed', 'error': 'protected_transport_unavailable'})
        finally:
            process = self.processes.pop(identity, None)
            if process is not None and process.returncode is None:
                process.terminate()
                try: await asyncio.wait_for(process.wait(), 5)
                except (TimeoutError, asyncio.TimeoutError): process.kill();await process.wait()

    def start(self, identity):
        if not self.agent.enabled: return
        if identity not in self.tasks or self.tasks[identity].done():
            atomic_json(self.root/identity/'status.json', {'state': 'preparing'})
            self.tasks[identity] = asyncio.create_task(self.launch(identity))

    async def restore(self):
        for identity in self.records(): self.start(identity)

    async def close(self):
        tasks = list(self.tasks.values());self.tasks.clear()
        for task in tasks: task.cancel()
        if tasks: await asyncio.gather(*tasks, return_exceptions=True)

    def retired(self, identity):
        path = self.root/'retired.json'
        return path.exists() and identity in json.loads(path.read_text())

    def retire(self, identity):
        self.root.mkdir(parents=True, mode=0o700, exist_ok=True)
        path = self.root/'retired.json'
        values = json.loads(path.read_text()) if path.exists() else {}
        values[identity] = int(time.time())
        # Global revision fencing also rejects delayed requests after older
        # control-operation tombstones have left this bounded cache.
        if len(values) > 1024:
            values = dict(sorted(values.items(), key=lambda row: row[1])[-1024:])
        atomic_json(path, values)

    async def request(self, method, identity, headers, body):
        if method == 'GET': return self.status(identity)
        if method == 'PUT' and self.retired(identity): raise RelayError('Protected generation was retired', 410)
        existing = self.records().get(identity)
        if method == 'PUT' and existing:
            if existing != body: raise RelayError('Protected generation already exists', 409)
            return self.status(identity)
        if method == 'PUT' and not self.agent.enabled:
            raise RelayError('Relay forwarding is disabled', 409)
        if method == 'DELETE' and not existing:
            if not self.retired(identity): self.agent.save(self.agent.configs())
            self.retire(identity)
            return {'generation': identity, 'state': 'absent'}
        if headers.get('if-match') != str(self.agent.revision): raise RelayError('Read routes before changing protected transport', 409)
        folder = self.root/identity
        if method == 'DELETE':
            self.agent.save(self.agent.configs())
            self.retire(identity)  # Fence delayed PUTs before releasing the listener.
            task = self.tasks.pop(identity, None)
            if task:task.cancel();await asyncio.gather(task, return_exceptions=True)
            self.observed.pop(identity, None)
            for path in folder.iterdir():
                if path.is_file():path.unlink()
            folder.rmdir()
            return {'generation': identity, 'state': 'absent'}
        value = self.validate(identity, body)
        if len(self.records()) >= 4: raise RelayError('Protected generation limit reached', 409)
        busy = {row['listen_port'] for row in self.agent.configs() if row['transport'] == 'udp'} | set(self.ports()) | {item.port for item in self.agent.measurements.values() if not item.closed}
        if value['listen_port'] in busy: raise RelayError('Protected UDP listener already reserved', 409)
        self.agent.save(self.agent.configs())
        folder.mkdir(parents=True, mode=0o700)
        atomic_json(folder/'request.json', value);atomic_json(folder/'status.json', {'state': 'preparing'})
        self.start(identity)
        return self.status(identity)


class Agent:
    def __init__(self, config_dir=CONFIG_DIR, state_dir=STATE_DIR, listen_host=None):
        listen_host = listen_host or ('::' if dual_stack_available() else '0.0.0.0')
        self.config_dir, self.state_dir, self.listen_host = Path(config_dir), Path(state_dir), listen_host
        settings = read_json(self.config_dir/'config.json')
        self.limits = resource_limits(settings.get('limits'))
        self.buffer_budget = UDPReceiveBudget(self.limits['udp_budget_mib'] * 1048576)
        self.session_budget = SessionBudget(self.limits['max_sessions'], self.limits['memory_budget_bytes'], self.buffer_budget)
        self.buffer_budget.pressure = self.session_budget.pressure
        self.buffer_budget.record_rejection = self.session_budget.reject
        self.buffer_budget.headroom = lambda: self.limits['memory_budget_bytes'] - self.session_budget.memory_used
        self.routes, self.failed = {}, {}
        self.revision = 0
        self.enabled = True
        self.activation_receipts = {}
        self.lock = asyncio.Lock()
        self.http_connections = 0
        self.measurements = {}
        self.private_transport = PrivateTransport(self)
        self.security = ControllerPolicy(self.state_dir, atomic_json)
        self.api_context = None
        self.diagnostics = RelayDiagnostics(self.state_dir)

    def make_route(self, config):
        route = RelayRoute(config, self.listen_host, self.limits, self.session_budget, self.buffer_budget)
        # Reuse existing high-entropy controller authentication material, domain-separated.
        # Only an opaque reference is written to diagnostics; the key never is.
        route.diagnostic_ref = route_reference(bytes.fromhex(self.settings()['token_sha256']), config)
        route.diagnostic_closed = self.diagnostics.closed
        if config.get('auth'):
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(self.config_dir / 'server.crt', self.config_dir / 'server.key')
            route.tls_context = context
        return route

    def settings(self):
        config = json.loads((self.config_dir / 'config.json').read_text())
        inventory = read_inventory(self.config_dir, config)
        config['own_ips'] = list(set(config.get('own_ips', []) + inventory['ipv4'] + inventory['ipv6']))
        return config

    def save(self, configs, *, enabled=None, receipts=None):
        revision = self.revision + 1
        enabled = self.enabled if enabled is None else enabled
        receipts = self.activation_receipts if receipts is None else receipts
        atomic_json(self.state_dir / 'routes.json', {'revision': revision, 'items': configs,
                                                   'enabled': enabled, 'activations': receipts})
        self.revision = revision
        self.enabled, self.activation_receipts = enabled, receipts

    def configs(self):
        return [route.config for route in self.routes.values()] + [item['config'] for item in self.failed.values()]

    async def restore(self):
        path = self.state_dir / 'routes.json'
        if not path.exists(): return
        stored = json.loads(path.read_text())
        self.revision = stored['revision']
        self.enabled = stored.get('enabled', True)
        self.activation_receipts = stored.get('activations', {})
        if type(self.enabled) is not bool or not isinstance(self.activation_receipts, dict) or len(self.activation_receipts)>128:
            raise RelayError('Invalid saved activation state')
        for identity, value in self.activation_receipts.items():
            if (not re.fullmatch(r'[0-9a-f]{32}', identity) or not isinstance(value, dict)
                    or set(value) != {'id', 'enabled', 'observed_enabled', 'state', 'revision'}
                    or value['id'] != identity or type(value['enabled']) is not bool
                    or type(value['observed_enabled']) is not bool or type(value['revision']) is not int
                    or not 0 <= value['revision'] <= self.revision or value['state'] not in ('pending','applied','failed')):
                raise RelayError('Invalid saved activation receipt')
        interrupted = any(value['state']=='pending' for value in self.activation_receipts.values())
        if interrupted: self.enabled = False
        if len(stored['items']) > MAX_ROUTES: raise RelayError('Too many persisted routes')
        for config in stored['items']:
            route_id = config['id']
            config = validate_route(route_id, {k: v for k, v in config.items() if k != 'id'}, self.settings()['own_ips'])
            route = self.make_route(config)
            try:
                if self.enabled: await route.start()
                self.routes[route_id] = route
            except OSError:
                self.failed[route_id] = {'config': config, 'error': 'Listener unavailable; check port conflicts'}
        if interrupted:
            receipts = {key: {**value, 'state':'failed', 'observed_enabled':False, 'revision':self.revision+1}
                        if value['state']=='pending' else value for key,value in self.activation_receipts.items()}
            self.save(self.configs(), enabled=False, receipts=receipts)

    def route_inventory(self):
        items = [route.status() for route in self.routes.values()] + [
            {**public_route(item['config']), 'state':'failed', 'error':item['error'], 'target_verified':False}
            for item in self.failed.values()]
        if not self.enabled:
            items = [{**item, 'state':'disabled', 'sessions':0} for item in items]
        return items

    async def suspend_forwarding(self):
        for item in self.measurements.values(): item.close()
        results = await asyncio.gather(*(route.close() for route in self.routes.values()),
                                       self.private_transport.close(), return_exceptions=True)
        await asyncio.sleep(0)  # Complete scheduled UDP transport closes before acknowledging.
        if any(isinstance(result, BaseException) for result in results):
            raise RelayError('Relay forwarding shutdown was not confirmed', 503)

    async def resume_forwarding(self, configs):
        routes = {config['id']:self.make_route(config) for config in configs}
        self.routes, self.failed = routes, {}
        # The persisted intent stays disabled until every listener has been restored.
        self.enabled = True
        for route in self.routes.values():
            await route.start()
        await self.private_transport.restore()
        generations = self.private_transport.records()
        deadline = time.monotonic()+5
        while generations:
            states = [self.private_transport.status(identity)['state'] for identity in generations]
            if all(state=='listening' for state in states): break
            if any(state not in ('preparing','listening') for state in states) or time.monotonic()>=deadline:
                raise RelayError('Protected transport restoration was not confirmed', 503)
            await asyncio.sleep(.05)

    async def activation_request(self, method, identity, headers, body):
        previous = self.activation_receipts.get(identity)
        if method=='GET':
            if previous is None: raise RelayError('Activation operation not found', 404)
            return dict(previous)
        if not isinstance(body, dict) or set(body)!={'enabled'} or type(body['enabled']) is not bool:
            raise RelayError('Expected an enabled boolean', 422)
        if previous is not None:
            if previous['enabled']!=body['enabled']: raise RelayError('Activation identity changed', 409)
            return dict(previous)
        if 'if-match' not in headers: raise RelayError('If-Match revision is required', 428)
        if headers['if-match']!=str(self.revision): raise RelayError('Revision changed; read status again', 409)
        configs = self.configs()
        receipts = dict(list(self.activation_receipts.items())[-127:])
        pending = {'id':identity, 'enabled':body['enabled'], 'observed_enabled':False,
                   'state':'pending', 'revision':self.revision+1}
        receipts[identity] = pending
        # Persist the exact operation before closing sockets. Restarting an interrupted
        # operation must leave traffic off; a lost acknowledgement never replays it.
        self.save(configs, enabled=False, receipts=receipts)
        state = 'applied'
        try:
            await self.suspend_forwarding()
            if body['enabled']: await self.resume_forwarding(configs)
            result = {**pending, 'observed_enabled':self.enabled, 'state':state, 'revision':self.revision+1}
            self.save(configs, receipts={**self.activation_receipts, identity:result})
        except BaseException as exc:
            self.enabled = False
            await asyncio.shield(self.suspend_forwarding())
            result = {**pending, 'observed_enabled':False, 'state':'failed', 'revision':self.revision+1}
            self.save(configs, enabled=False, receipts={**self.activation_receipts, identity:result})
            if not isinstance(exc, Exception): raise
        return dict(result)

    def authorize(self, headers):
        token = headers.get('authorization', '')
        if not token.startswith('Bearer ') or len(token) > 256:
            raise RelayError('Unauthorized', 401)
        expected = self.settings()['token_sha256']
        actual = hashlib.sha256(token[7:].encode()).hexdigest()
        if not hmac.compare_digest(actual, expected): raise RelayError('Unauthorized', 401)

    async def dispatch(self, method, path, headers, body, peer=None):
        self.authorize(headers)
        try:
            if not self.security.permits_peer(peer): raise SecurityError('Controller source is not allowed')
        except SecurityError as exc:
            raise RelayError(str(exc), exc.status) from None
        if path == '/v1/controller' and method == 'PUT':
            async with self.lock:
                try: return self.security.bind(peer, body)
                except (SecurityError, ValueError) as exc: raise RelayError(str(exc), getattr(exc, 'status', 422)) from None
        if path == '/v1/update-source' and method == 'PUT':
            try: source = validate_source(body)
            except (ValueError, TypeError) as exc: raise RelayError('Invalid update source', 422) from None
            async with self.lock:
                saved = self.state_dir/'update-source.json'
                try: unchanged = read_json(saved) == source
                except (OSError, ValueError, TypeError): unchanged = False
                if not unchanged: atomic_json(saved, source)
            return {'configured': True}
        if method == 'GET' and path == '/v1/status':
            return {'api_version': 1, 'version': VERSION, 'revision': self.revision,
                    'routes': len(self.routes) if self.enabled else len(self.configs()), 'enabled':self.enabled,
                    'failed_routes': len(self.failed) if self.enabled else 0, 'transports': ['tcp', 'udp'], 'address_family': 'ipv4',
                    'listen_ports': {'min': PORT_MIN, 'max': PORT_MAX}, 'max_routes': MAX_ROUTES,
                    'addresses': read_inventory(self.config_dir, self.settings()),
                    'updates': self.update_status(),
                    'capabilities': ['udp-measurement-v1', 'udp-measurement-v2', 'manual-update-v1', 'panel-update-source-v1', 'private-transport-v1', 'interval-diagnostics-v1', 'controller-binding-v1', 'authenticated-tcp-v1', 'activation-v1', 'source-restricted-routes-v1'],
                    'security': self.security.snapshot(self.configs()),
                    'limits': dict(self.limits),
                    'address_checks': self.address_checks(),
                    'client_address_families': ['ipv4', 'ipv6'] if self.listen_host == '::' else ['ipv4']}
        if method == 'GET' and path == '/v1/routes':
            return {'revision': self.revision, 'private_ingress_ports': self.private_transport.ports(), 'reserved_udp_ports': sorted(item.port for item in self.measurements.values() if not item.closed), 'items': self.route_inventory()}
        activation = re.fullmatch(r'/v1/activation/([0-9a-f]{32})', path)
        if activation and method in ('GET','PUT'):
            async with self.lock:
                return await self.activation_request(method, activation[1], headers, body)
        update = re.fullmatch(r'/v1/updates/([0-9a-f]{32})', path)
        if update and method in ('PUT', 'GET'):
            async with self.lock:
                return self.update_request(method, update[1], body)
        private = re.fullmatch(r'/v1/private-transports/([0-9a-f]{32})', path)
        if private and method in ('PUT', 'GET', 'DELETE'):
            async with self.lock:
                return await self.private_transport.request(method, private[1], headers, body)
        measure = re.fullmatch(r'/v1/measurements/([0-9a-f]{32})', path)
        if measure:
            async with self.lock:
                return await self.measurement_request(method, measure[1], body)
        match = re.fullmatch(r'/v1/routes/([a-zA-Z0-9][a-zA-Z0-9_-]{0,63})', path)
        if not match or method not in ('PUT', 'DELETE'): raise RelayError('Not found', 404)
        route_id = match[1]
        async with self.lock:
            existing = self.routes.get(route_id)
            failed = self.failed.get(route_id)
            if method == 'PUT':
                config = validate_route(route_id, body, self.settings()['own_ips'])
                if existing and config == existing.config:
                    return {'revision': self.revision, 'item': next(item for item in self.route_inventory() if item['id']==route_id)}
                if not self.enabled: raise RelayError('Relay forwarding is disabled', 409)
                if existing or failed: raise RelayError('Route id already exists; delete before replacing', 409)
                try: self.security.authorize_route(config)
                except SecurityError as exc: raise RelayError(str(exc), exc.status) from None
            elif not existing and not failed:
                return {'revision': self.revision, 'deleted': route_id}
            if 'if-match' not in headers: raise RelayError('If-Match revision is required', 428)
            if headers['if-match'] != str(self.revision): raise RelayError('Revision changed; read routes again', 409)
            if method == 'DELETE':
                self.save([item for item in self.configs() if item['id'] != route_id])
                if existing:
                    await existing.close()
                    del self.routes[route_id]
                self.failed.pop(route_id, None)
                return {'revision': self.revision, 'deleted': route_id}
            if len(self.routes) + len(self.failed) >= MAX_ROUTES: raise RelayError('Route limit reached', 409)
            if config['transport'] == 'udp' and config['listen_port'] in self.private_transport.ports():
                raise RelayError('UDP listener reserved by protected transport', 409)
            if any(item['listen_port'] == config['listen_port'] and item['transport'] == config['transport'] for item in self.configs()):
                raise RelayError('Listener already reserved', 409)
            route = self.make_route(config)
            try:
                await route.start()
            except OSError:
                raise RelayError('Listener unavailable; check port conflicts', 409)
            try:
                self.save(self.configs() + [config])
            except BaseException:
                await route.close()
                raise
            self.routes[route_id] = route
            return {'revision': self.revision, 'item': route.status()}

    def update_channel(self):
        try:
            value = read_json(self.config_dir/'channel.json')
            return value['channel'] if value in ({'channel': 'stable'}, {'channel': 'test'}) else 'unknown'
        except (OSError, ValueError, TypeError): return 'stable'

    def update_status(self):
        enabled = False
        try:
            settings = read_json(self.config_dir / 'updates.json')
            if not isinstance(settings, dict) or type(settings.get('enabled')) is not bool:
                raise ValueError('Invalid update settings')
            enabled = settings['enabled']
            path = self.config_dir / 'update-status.json'
            value = read_json(path) if path.exists() else {'state': 'unchecked'}
            if not isinstance(value, dict) or value.get('state') not in ('unchecked', 'current', 'updated', 'disabled', 'failed', 'unknown'):
                raise ValueError('Invalid update status')
            if any(key in value and not isinstance(value[key], str) for key in ('checked_at', 'version')):
                raise ValueError('Invalid update metadata')
            result = {'enabled': enabled, 'interval_hours': 24, 'channel': self.update_channel(),
                      **{key: value[key] for key in ('state', 'checked_at', 'version') if key in value}}
            manual = self.manual_update_status()
            if manual is not None and not isinstance(manual, dict): raise ValueError('Invalid manual update status')
            if manual: result['manual'] = manual
            return result
        except (OSError, ValueError, TypeError, AttributeError):
            return {'enabled': enabled, 'interval_hours': 24, 'state': 'unknown'}

    def manual_update_status(self):
        path = self.state_dir/'update-request.json'
        if path.exists():
            value = json.loads(path.read_text())
            status = self.config_dir/'manual-update-status.json'
            if status.exists():
                observed = json.loads(status.read_text())
                if observed.get('id') == value.get('id'): return observed
            return {**value, 'state': 'queued' if time.time()-value['requested_at'] < 900 else 'unknown'}
        path = self.config_dir/'manual-update-status.json'
        return json.loads(path.read_text()) if path.exists() else None

    def update_request(self, method, identity, body):
        previous = self.manual_update_status()
        if method == 'GET':
            if not previous or previous.get('id') != identity: raise RelayError('Update request unavailable', 404)
            return previous
        if not isinstance(body, dict) or set(body) != {'version', 'digest'} or not isinstance(body['version'], str) or not re.fullmatch(r'\d{1,6}\.\d{1,6}\.\d{1,6}', body['version']) or not isinstance(body['digest'], str) or not re.fullmatch(r'sha256:[0-9a-f]{64}', body['digest']):
            raise RelayError('Invalid update request')
        if previous and previous.get('id') == identity:
            if any(previous.get(key) != body[key] for key in body): raise RelayError('Update request changed', 409)
            return previous
        if (self.state_dir/'update-request.json').exists() or previous and previous.get('state') in ('queued', 'running', 'unknown'):
            raise RelayError('Previous update result must be confirmed', 409)
        if tuple(map(int, body['version'].split('.'))) <= tuple(map(int, VERSION.split('.'))):
            raise RelayError('Only a newer Agent version can be installed', 409)
        request = {**body, 'id': identity, 'requested_at': time.time()}
        atomic_json(self.state_dir/'update-request.json', request)
        return {**request, 'state': 'queued'}

    async def measurement_request(self, method, identity, body):
        existing = self.measurements.get(identity)
        if method == 'DELETE':
            if existing: existing.close(); self.measurements.pop(identity, None)
            return {'deleted': identity}
        if method == 'GET':
            if not existing: raise RelayError('Measurement unavailable', 404)
            return existing.status()
        if method != 'PUT': raise RelayError('Not found', 404)
        if not self.enabled: raise RelayError('Relay forwarding is disabled', 409)
        try: settings = validate_measurement(identity, body, self.settings()['own_ips'])
        except (ValueError, TypeError, KeyError): raise RelayError('Invalid measurement settings') from None
        if existing:
            if existing.closed: raise RelayError('Measurement expired; use a new identity', 409)
            if existing.settings != settings: raise RelayError('Measurement identity changed', 409)
            return existing.status()
        self.measurements = {key: item for key, item in self.measurements.items() if not item.closed}
        if len(self.measurements) >= 2 or settings['route_id'] not in self.routes:
            raise RelayError('Measurement limit or route unavailable', 409)
        used = {item['listen_port'] for item in self.configs() if item['transport'] == 'udp'} | {item.port for item in self.measurements.values()} | set(self.private_transport.ports())
        item = Measurement(identity, settings)
        try: await item.start(self.listen_host, [port for port in range(PORT_MIN, PORT_MAX + 1) if port not in used])
        except OSError: raise RelayError('Measurement listener unavailable', 409) from None
        self.measurements[identity] = item
        return item.status()

    def address_checks(self):
        try:
            return fresh_checks(read_json(self.config_dir / 'addresses.json'))
        except (OSError, ValueError):
            return []

    async def http_client(self, reader, writer):
        if self.http_connections >= 32:
            writer.close()
            return
        self.http_connections += 1
        status, payload = 200, {}
        respond = False
        try:
            peer = writer.get_extra_info('peername')
            if peer is None or not self.security.permits_peer(peer[0]): return
            if self.api_context is not None:
                await writer.start_tls(self.api_context, ssl_handshake_timeout=5)
            respond = True
            raw = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 5)
            if len(raw) > 8192: raise RelayError('Headers too large', 431)
            lines = raw.decode('ascii').split('\r\n')
            method, path, version = lines[0].split(' ')
            if version != 'HTTP/1.1': raise RelayError('HTTP/1.1 required', 400)
            headers = {}
            for line in lines[1:]:
                if not line: continue
                key, value = line.split(':', 1)
                key = key.lower()
                if key in headers: raise RelayError('Duplicate headers', 400)
                headers[key] = value.strip()
            self.authorize(headers)  # reject before reading a body
            if 'transfer-encoding' in headers: raise RelayError('Chunked bodies are not supported', 400)
            size = int(headers.get('content-length', '0'))
            if not 0 <= size <= 16384: raise RelayError('Body too large', 413)
            data = await asyncio.wait_for(reader.readexactly(size), 5) if size else b'{}'
            payload = await self.dispatch(method, path, headers, json.loads(data), peer[0])
        except SecurityError as exc:
            status, payload = exc.status, {'detail': str(exc)}
        except RelayError as exc:
            status, payload = exc.status, {'detail': str(exc)}
        except (OSError, ValueError, UnicodeError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
            status, payload = 400, {'detail': 'Malformed or incomplete request'}
        except Exception:
            status, payload = 503, {'detail': 'Agent storage or configuration unavailable'}
        finally:
            try:
                if respond:
                    output = json.dumps(payload).encode()
                    writer.write(f'HTTP/1.1 {status} Response\r\nContent-Type: application/json\r\nContent-Length: {len(output)}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n'.encode() + output)
                    await asyncio.wait_for(writer.drain(), 5)
            except (OSError, TimeoutError, asyncio.TimeoutError): pass
            writer.close()
            self.http_connections -= 1

    async def watch_memory(self):
        # Connections can become idle while their native heaps remain resident.
        # Recovery must not depend on another client arriving first.
        while True:
            self.session_budget.pressure.available()
            try: await self.diagnostics.tick(self)
            except Exception:
                # Diagnostics must never interrupt memory recovery or live traffic.
                self.diagnostics.log.failures += 1
            await asyncio.sleep(1)

    async def serve(self):
        self.diagnostics.forensics.start()
        await self.restore()
        await self.private_transport.restore()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(self.config_dir / 'server.crt', self.config_dir / 'server.key')
        self.api_context = context
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for signum in (signal.SIGTERM, signal.SIGINT): loop.add_signal_handler(signum, stop.set)
        port = self.settings().get('api_port', API_PORT)
        if type(port) is not int or not 1024 <= port <= 65535 or PORT_MIN <= port <= PORT_MAX:
            raise RelayError('Invalid Relay API port')
        sock = socket.socket(socket.AF_INET6 if ':' in self.listen_host else socket.AF_INET, socket.SOCK_STREAM)
        if ':' in self.listen_host:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.listen_host, port))
        sock.listen(128)
        sock.setblocking(False)
        server = await asyncio.start_server(self.http_client, sock=sock, limit=8192)
        memory_task = asyncio.create_task(self.watch_memory())
        try:
            async with server:
                await stop.wait()
        finally:
            memory_task.cancel()
            await asyncio.gather(memory_task, return_exceptions=True)
            for item in self.measurements.values(): item.close()
            for route in self.routes.values(): await route.close()
            await self.private_transport.close()


if __name__ == '__main__':
    import sys
    if '--version' in sys.argv: print(display_version())
    elif '--prune-diagnostics' in sys.argv:
        DiagnosticLog(STATE_DIR).prune()
        ForensicLog(STATE_DIR).prune()
    else: asyncio.run(Agent().serve())
