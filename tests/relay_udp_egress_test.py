"""Deterministic send congestion, independent of host bandwidth or socket buffers."""
import asyncio
from collections import deque
import json
import socket
import sys
import tempfile
from pathlib import Path
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from relay_agent_test import relay


class SocketTransport:
    def __init__(self):
        self.buffer = 1
        self.writes = []
        self.block_after = None

    def set_write_buffer_limits(self, **kwargs):
        pass

    def get_write_buffer_size(self):
        return self.buffer

    def sendto(self, data, *address):
        self.writes.append((data, address))
        if self.block_after == len(self.writes):
            self.buffer = len(data)


class HeaderDriftTransport(SocketTransport):
    """CPython 3.13.5 retains header accounting after the actual queue drains."""
    def __init__(self, *, corrected=False):
        super().__init__()
        self.buffer = 0
        self._buffer = deque()
        self.blocked = True
        self.corrected = corrected
        self.protocol = None
        self.resumes = 0

    def is_closing(self): return False

    def sendto(self, data, *address):
        if self.blocked:
            self._buffer.append((data, address))
            self.buffer += len(data) + 8
        else:
            self.writes.append((data, address))

    def _sendto_ready(self):
        if self.blocked: return
        while self._buffer:
            data, address = self._buffer.popleft()
            self.buffer -= len(data) + (8 if self.corrected else 0)
            self.writes.append((data, address))
        self._maybe_resume_protocol()

    def _maybe_resume_protocol(self):
        if self.buffer == 0:
            self.resumes += 1
            self.protocol.resume()

    @property
    def _buffer_size(self): return self.buffer

    @_buffer_size.setter
    def _buffer_size(self, value): self.buffer = value


class EgressTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.route = relay.RelayRoute({'id': 'test', 'transport': 'udp'})
        self.transport = SocketTransport()
        self.now = 10.
        self.sender = relay.UDPWriteQueue(self.route, self.transport, 'to_client',
                                          clock=lambda: self.now)

    async def asyncTearDown(self):
        self.sender.close()
        self.assertEqual(self.route.udp_write_bytes, 0)
        self.assertEqual(self.route.session_budget.memory_used, 0)

    async def test_python_313_header_drift_cannot_stall_waiting_replies(self):
        for corrected in (False, True):
            with self.subTest(corrected_runtime=corrected):
                transport = HeaderDriftTransport(corrected=corrected)
                sender = relay.UDPWriteQueue(self.route, transport, 'to_client')
                transport.protocol = sender
                try:
                    sender.send(b'first', ('127.0.0.1', 1))
                    sender.send(b'second', ('127.0.0.1', 2))
                    transport._sendto_ready()  # A still-blocked queue must not be discarded.
                    self.assertTrue(transport._buffer)
                    self.assertGreater(self.route.udp_write_bytes, 0)
                    transport.blocked = False
                    transport._sendto_ready()
                    self.assertEqual([data for data, _ in transport.writes], [b'first', b'second'])
                    self.assertEqual(transport.get_write_buffer_size(), 0)
                    self.assertEqual(self.route.udp_write_bytes, 0)
                    self.assertEqual(transport.resumes, 1)
                finally: sender.close()

    async def test_one_busy_client_cannot_consume_the_route_queue(self):
        for _ in range(100):
            self.sender.send(b'a' * 1200, ('127.0.0.1', 1))
        self.assertGreater(self.route.dropped_packets, 0)
        self.assertTrue(self.sender.send(b'b', ('127.0.0.1', 2)))
        self.transport.buffer = 0
        self.sender.resume()
        await asyncio.sleep(0)
        self.assertEqual([x[0][:1] for x in self.transport.writes[:2]], [b'a', b'b'])

    async def test_single_peer_burst_borrows_spare_capacity_and_yields_to_new_peer(self):
        peer = ('127.0.0.1', 1)
        payload = b'a' * 1200
        accepted = sum(self.sender.send(payload, peer) for _ in range(80))
        self.assertEqual(accepted, 80)
        self.assertEqual(self.route.dropped_packets, 0)
        self.assertLessEqual(self.route.udp_write_bytes,
                             relay.UDP_WRITE_LIMIT - relay.UDP_WRITE_PEER_LIMIT)
        # A newly queued peer keeps its turn even while the old peer is above
        # its ordinary allowance; further borrowing stops under contention.
        self.assertTrue(self.sender.send(b'b', ('127.0.0.1', 2)))
        self.assertFalse(self.sender.send(payload, peer))
        self.assertEqual(self.route.status()['diagnostics']['udp_send_drop_reasons']['peer_limit'], 1)
        self.transport.buffer = 0
        self.sender.resume()
        for _ in range(5): await asyncio.sleep(0)
        self.assertEqual([x[0][:1] for x in self.transport.writes[:2]], [b'a', b'b'])
        self.assertEqual(len(self.transport.writes), 81)
        self.assertEqual(self.route.udp_write_bytes, 0)

    async def test_borrowing_is_shared_by_both_directions_and_recovers_after_overload(self):
        upstream = relay.UDPWriteQueue(self.route, SocketTransport(), 'to_upstream', clock=lambda: self.now)
        try:
            accepted = sum(upstream.send(b'u' * 1200) for _ in range(80))
            self.assertEqual(accepted, 80)
            # The other direction still gets an ordinary share. Long bursts
            # remain bounded including metadata and report their actual cause.
            for peer in range(1000): self.sender.send(b'd' * 1200, peer)
            self.assertLessEqual(self.route.udp_write_bytes, relay.UDP_WRITE_LIMIT)
            self.assertGreater(self.route.udp_write_drop_reasons['route_limit'], 0)
            self.now += relay.UDP_WRITE_SECONDS + .001
            self.sender.flush(); upstream.flush()
            self.assertEqual(self.route.udp_write_bytes, 0)
            self.assertGreater(self.route.udp_write_drop_reasons['expired'], 0)
            self.assertEqual(sum(self.route.udp_write_drop_reasons.values()),
                             sum(self.route.udp_write_drops.values()))
            upstream.transport.buffer = 0
            self.assertTrue(upstream.send(b'fresh'))
            self.assertEqual(upstream.transport.writes[-1][0], b'fresh')
        finally: upstream.close()

    async def test_releasing_a_full_queue_yields_to_other_event_loop_work(self):
        for peer in range(120): self.sender.send(b'payload', peer)
        self.transport.buffer = 0
        self.sender.resume()
        observed = []
        asyncio.get_running_loop().call_soon(lambda: observed.append(len(self.transport.writes)))
        await asyncio.sleep(0)
        self.assertTrue(observed)
        self.assertGreater(observed[0], 0)
        self.assertLess(observed[0], 120)
        for _ in range(10):
            if len(self.transport.writes) == 120: break
            await asyncio.sleep(0)
        self.assertEqual(len(self.transport.writes), 120)

    async def test_backpressure_retains_only_one_datagram_in_transport(self):
        for _ in range(5):
            self.sender.send(b'payload', ('127.0.0.1', 1))
        self.transport.buffer = 0
        self.transport.block_after = 1
        self.sender.resume()
        self.assertEqual(len(self.transport.writes), 1)
        self.assertGreater(self.route.udp_write_bytes, 0)
        self.transport.buffer = 0
        self.sender.resume()
        self.assertEqual(len(self.transport.writes), 5)
        self.assertEqual(self.route.udp_write_bytes, 0)

    async def test_stalled_send_expires_without_replaying_old_packets(self):
        self.sender.send(b'old', ('127.0.0.1', 1))
        self.now += 1
        self.sender.flush()
        self.assertEqual(self.route.udp_write_bytes, 0)
        self.transport.buffer = 0
        self.sender.resume()
        self.assertEqual(self.transport.writes, [])
        self.assertEqual(self.route.udp_write_expired, 1)
        self.assertTrue(self.sender.send(b'fresh', ('127.0.0.1', 1)))
        self.assertEqual(self.transport.writes[0][0], b'fresh')

    async def test_deadline_timer_frees_stalled_queue_without_new_packets(self):
        sender = relay.UDPWriteQueue(self.route, self.transport, 'to_upstream')
        try:
            sender.send(b'stalled')
            await asyncio.sleep(relay.UDP_WRITE_SECONDS * 2)
            self.assertEqual(self.route.udp_write_bytes, 0)
            self.assertEqual(self.route.udp_write_expired, 1)
        finally: sender.close()

    async def test_payload_and_metadata_share_one_bound_across_directions(self):
        other = relay.UDPWriteQueue(self.route, SocketTransport(), 'to_upstream')
        try:
            for peer in range(10):
                for _ in range(30): self.sender.send(b'x' * 1200, peer)
            before = self.route.udp_write_bytes
            accepted = other.send(b'y' * 1200)
            self.assertLessEqual(self.route.udp_write_bytes, relay.UDP_WRITE_LIMIT)
            self.assertEqual(self.route.udp_write_bytes, before + (2224 if accepted else 0))
        finally: other.close()

    async def test_late_old_session_callback_does_not_discard_replacement_reply(self):
        peer = ('127.0.0.1', 1)
        old = relay.UpstreamUDP(self.route, peer)
        replacement = relay.UpstreamUDP(self.route, peer)
        self.route.writer = self.sender
        self.route.sessions[peer] = replacement
        self.sender.send(b'new-generation', peer)
        old.connection_lost(None)
        self.transport.buffer = 0
        self.sender.resume()
        self.assertEqual(self.transport.writes[0][0], b'new-generation')

    async def test_idle_expiry_discards_both_directions_before_reusing_peer(self):
        peer = ('127.0.0.1', 1)
        old = relay.UpstreamUDP(self.route, peer)
        old.writer = relay.UDPWriteQueue(self.route, SocketTransport(), 'to_upstream')
        aborted = []
        old.transport = SimpleNamespace(abort=lambda: aborted.append(True), close=lambda: aborted.append(False))
        old.touched -= relay.UDP_SESSION_IDLE_TIMEOUT + 1
        self.route.writer = self.sender
        self.route.sessions[peer] = old
        old.writer.send(b'old-request')
        self.sender.send(b'old-reply', peer)
        self.route.expire_idle_sessions()
        self.assertEqual(aborted, [True])
        self.assertEqual(self.route.udp_write_bytes, 0)
        self.sender.send(b'new-reply', peer)
        self.transport.buffer = 0
        self.sender.resume()
        self.assertEqual([x[0] for x in self.transport.writes], [b'new-reply'])

    async def test_socket_error_codes_and_direction_are_bounded_without_raw_details(self):
        import errno
        self.route.socket_error(OSError(errno.ENOBUFS, 'secret socket detail'), 'to_client')
        self.route.socket_error(OSError(errno.ECONNREFUSED, 'secret upstream'), 'to_upstream')
        status = self.route.status()['diagnostics']
        self.assertEqual(status['udp_send_errors_to_client'], 1)
        self.assertEqual(status['udp_send_errors_to_upstream'], 1)
        self.assertEqual(status['udp_socket_error_counts'], {'no_buffer': 1, 'refused': 1})
        self.assertNotIn('secret', json.dumps(status))

    async def test_both_directions_share_memory_with_tcp_and_do_not_evict_sessions(self):
        tcp = relay.RelayRoute({'transport': 'tcp'}, session_budget=self.route.session_budget)
        slot = tcp.admit()
        self.route.session_budget.memory_limit = slot.cost + relay.UDP_WRITE_OVERHEAD + 300
        upstream = relay.UDPWriteQueue(self.route, SocketTransport(), 'to_upstream')
        try:
            self.assertTrue(self.sender.send(b'x' * 200, ('127.0.0.1', 1)))
            self.assertFalse(upstream.send(b'y' * 200))
            self.assertIn(slot, tcp.slots)
            self.assertEqual(self.route.udp_write_memory_drops, 1)
            self.sender.close()
            self.assertEqual(self.route.session_budget.memory_used, slot.cost)
        finally:
            upstream.close()
            slot.release()

    async def test_live_memory_refusal_does_not_close_active_session(self):
        slot = self.route.admit()
        self.route.session_budget.pressure = relay.MemoryPressure(sample=lambda: 0, reclaim=lambda: None)
        try:
            self.assertFalse(self.sender.send(b'payload', ('127.0.0.1', 1)))
            self.assertIn(slot, self.route.slots)
            self.assertEqual(self.route.udp_write_bytes, 0)
            self.assertEqual(self.route.udp_write_memory_drops, 1)
        finally: slot.release()

    async def test_close_releases_inflight_reservation_idempotently(self):
        self.transport.buffer = 0
        self.transport.block_after = 1
        self.sender.send(b'inflight', ('127.0.0.1', 1))
        self.assertGreater(self.route.udp_write_bytes, 0)
        self.sender.close(); self.sender.close()
        self.assertEqual(self.route.udp_write_bytes, 0)

    async def test_writable_socket_reuses_one_route_reserve_without_per_packet_admission(self):
        self.assertTrue(self.route.reserve_udp_write())
        reserved = self.route.session_budget.memory_used
        self.transport.buffer = 0
        try:
            with patch.object(self.route.session_budget.pressure, 'fits', side_effect=AssertionError('per-packet memory probe')):
                for _ in range(1000): self.assertTrue(self.sender.send(b'payload', ('127.0.0.1', 1)))
            self.assertEqual(self.route.session_budget.memory_used, reserved)
            self.assertEqual(self.route.udp_write_bytes, 0)
        finally:
            self.sender.close(); self.route.release_udp_write()

    async def test_prepaid_inflight_and_waiting_packets_do_not_double_charge_or_leak(self):
        self.assertTrue(self.route.reserve_udp_write())
        reserved = self.route.session_budget.memory_used
        self.transport.buffer = 0; self.transport.block_after = 1
        try:
            self.sender.send(b'first', ('127.0.0.1', 1))
            self.assertTrue(self.route.udp_write_loan)
            self.assertEqual(self.route.session_budget.memory_used, reserved)
            self.sender.send(b'second', ('127.0.0.1', 1))
            self.assertGreater(self.route.session_budget.memory_used, reserved)
            self.transport.buffer = 0; self.sender.resume()
            self.assertFalse(self.route.udp_write_loan)
            self.assertEqual(self.route.session_budget.memory_used, reserved)
            self.assertEqual(self.route.udp_write_bytes, 0)
        finally:
            self.sender.close(); self.route.release_udp_write()

    async def test_unavailable_route_reserve_keeps_small_packet_admission(self):
        self.route.session_budget.memory_limit = relay.UDP_WRITE_OVERHEAD + 10
        self.assertFalse(self.route.reserve_udp_write())
        self.assertTrue(self.sender.send(b'x', ('127.0.0.1', 1)))
        self.assertEqual(self.route.udp_write_reserve, 0)

    async def test_route_close_releases_its_prepaid_inflight_memory(self):
        self.route.writer = self.sender
        self.route.reserve_udp_write()
        self.transport.buffer = 0; self.transport.block_after = 1
        self.sender.send(b'blocked', ('127.0.0.1', 1))
        await self.route.close(); await self.route.close()
        self.assertEqual(self.route.udp_write_reserve, 0)
        self.assertFalse(self.route.udp_write_loan)

    async def test_queue_metadata_and_zero_length_packets_are_bounded(self):
        for peer in range(10000):
            self.sender.send(b'', ('127.0.0.1', peer))
        self.assertLessEqual(self.route.udp_write_bytes, relay.UDP_WRITE_LIMIT)
        self.assertLessEqual(len(self.sender.queues), relay.UDP_WRITE_LIMIT // relay.UDP_WRITE_OVERHEAD)
        public = json.dumps(self.route.status())
        self.assertNotIn('127.0.0.1', public)
        self.assertGreater(self.route.dropped_packets, 0)

    async def test_close_cancels_pending_callbacks_and_returns_memory_once(self):
        self.sender.send(b'private-payload', ('127.0.0.1', 1234))
        self.sender.close()
        self.sender.close()
        self.transport.buffer = 0
        self.sender.resume()
        await asyncio.sleep(0)
        self.assertEqual(self.transport.writes, [])
        self.assertEqual(self.route.errors, 0)

    async def test_dead_peer_removal_preserves_other_client(self):
        self.sender.send(b'old-generation', ('127.0.0.1', 1))
        self.sender.send(b'other', ('127.0.0.1', 2))
        self.sender.discard(('127.0.0.1', 1))
        self.transport.buffer = 0
        self.sender.resume()
        self.assertEqual([x[0] for x in self.transport.writes], [b'other'])

    async def test_socket_error_releases_reservation_and_keeps_other_peer(self):
        import errno
        self.sender.send(b'bad', ('127.0.0.1', 1))
        self.sender.send(b'good', ('127.0.0.1', 2))
        original = self.transport.sendto
        def send(data, *address):
            if data == b'bad':
                raise OSError(errno.ENETUNREACH, 'private operating system detail')
            original(data, *address)
        self.transport.sendto = send
        self.transport.buffer = 0
        self.sender.resume()
        self.assertEqual([x[0] for x in self.transport.writes], [b'good'])
        self.assertEqual(self.route.error_counts, {'udp_network_unreachable': 1})
        self.assertNotIn('private operating', json.dumps(self.route.status()))

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux datagram socket backpressure')
    async def test_real_socket_blocking_and_resume_preserve_queued_datagrams(self):
        # A local datagram pair gives real EAGAIN instead of silently dropping
        # packets as an overloaded IP receiver can. Exercise asyncio's actual
        # pause/resume callbacks and selector writer, with no patched sendto.
        temporary = tempfile.TemporaryDirectory()
        left = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        right = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        left.bind(temporary.name + '/left'); right.bind(temporary.name + '/right')
        left.connect(temporary.name + '/right'); right.connect(temporary.name + '/left')
        left.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        left.setblocking(False); right.setblocking(False)
        route = self.route
        class Protocol(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.writer = relay.UDPWriteQueue(route, transport, 'to_upstream')
            def resume_writing(self): self.writer.resume()
            def pause_writing(self): pass
        transport, protocol = await asyncio.get_running_loop().create_datagram_endpoint(Protocol, sock=left)
        try:
            # Exceed the ordinary 64 KiB peer allowance while the socket is
            # blocked, exercising spare-capacity borrowing on a real transport.
            count = 80
            for number in range(count):
                self.assertTrue(protocol.writer.send(number.to_bytes(4, 'big') + bytes(1196)))
            self.assertGreater(transport.get_write_buffer_size(), 0)
            # Python 3.13 also accounts for the eight-byte datagram header.
            self.assertEqual(len(transport._buffer), 1)
            self.assertLessEqual(transport.get_write_buffer_size(), 1208)
            self.assertGreater(route.udp_write_bytes, 0)
            received = []
            for _ in range(count):
                data = await asyncio.wait_for(asyncio.get_running_loop().sock_recv(right, 2048), .5)
                received.append(int.from_bytes(data[:4], 'big'))
            self.assertEqual(received, list(range(count)))
            self.assertEqual(route.udp_write_bytes, 0)
            self.assertEqual(route.errors, 0)
        finally:
            protocol.writer.close(); transport.close(); right.close()
            await asyncio.sleep(0)
            temporary.cleanup()


class KernelReceiveTests(unittest.IsolatedAsyncioTestCase):
    def row(self, inode, drops):
        return f'0: private-local private-peer 07 0:0 00:0 0 0 0 {inode} 2 0 {drops}\n'

    def sock(self, inode): return SimpleNamespace(fileno=lambda: inode)

    async def test_missing_and_partial_counters_are_unknown_without_private_metadata(self):
        with tempfile.TemporaryDirectory() as name:
            proc = Path(name)
            (proc/'udp').write_text('header\n'+self.row(10, 9)+self.row(11, 3))
            records = [(self.sock(10), 2, [self.sock(11)]), (self.sock(99), 0, [])]
            rows = relay.udp_receive_snapshot(records, proc, stat=lambda fd: SimpleNamespace(st_ino=fd))
            self.assertEqual(rows[0]['listener_dropped_packets'], 9)
            self.assertEqual(rows[0]['sampled_upstream_dropped_packets'], 3)
            self.assertIsNone(rows[0]['upstream_dropped_packets'])
            self.assertFalse(rows[0]['complete'])
            self.assertFalse(rows[1]['available'])
            self.assertIsNone(rows[1]['listener_dropped_packets'])
            self.assertNotIn('private', json.dumps(rows))

    async def test_proc_scan_is_bounded_and_invalid_counts_do_not_become_zero(self):
        with tempfile.TemporaryDirectory() as name:
            proc = Path(name)
            (proc/'udp').write_text('header\n'+self.row(1, 0)*8192+self.row(10, 5))
            record = [(self.sock(10), 0, [])]
            stat = lambda fd: SimpleNamespace(st_ino=fd)
            self.assertIsNone(relay.udp_receive_snapshot(record, proc, stat)[0]['listener_dropped_packets'])
            (proc/'udp').write_text('header\n'+self.row(10, -1))
            self.assertFalse(relay.udp_receive_snapshot(record, proc, stat)[0]['available'])

    async def test_sampling_socket_budget_is_shared_between_routes(self):
        routes = [relay.RelayRoute({'transport': 'udp'}) for _ in range(2)]
        for route in routes:
            route.sessions = {i: SimpleNamespace(receive_socket=None) for i in range(1000)}
        captured = []
        def sample(records, proc):
            captured.extend(records)
            return [{'available': False} for _ in records]
        with patch.object(relay, 'udp_receive_snapshot', side_effect=sample):
            await relay.observe_udp_receives(routes)
        self.assertLessEqual(sum(1+len(row[2]) for row in captured), 128)
        self.assertTrue(all(row[2] for row in captured))
        self.assertTrue(all(row[1] == 1000 for row in captured))

    async def test_sampling_cannot_block_forwarding_loop_or_update_retired_route(self):
        route = relay.RelayRoute({'transport': 'udp'})
        started = threading.Event(); release = threading.Event()
        def sample(records, proc):
            started.set(); release.wait(2)
            return [{'available': True}]
        with patch.object(relay, 'udp_receive_snapshot', side_effect=sample):
            task = asyncio.create_task(relay.observe_udp_receives([route]))
            try:
                for _ in range(100):
                    if started.is_set(): break
                    await asyncio.sleep(.001)
                self.assertTrue(started.is_set())
                self.assertFalse(task.done())
                route.closed = True
            finally:
                release.set(); await task
        self.assertFalse(route.udp_receive_observation['available'])

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux socket kernel drop counters')
    async def test_real_receive_overflow_is_visible_even_without_agent_error(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            receiver.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            receiver.bind(('127.0.0.1', 0))
            for _ in range(256): sender.sendto(bytes(1200), receiver.getsockname())
            route = relay.RelayRoute({'id': 'probe', 'transport': 'udp'})
            route.receive_socket = receiver
            await relay.observe_udp_receives([route])
            status = route.status()
            self.assertEqual(status['errors'], 0)
            self.assertTrue(status['diagnostics']['udp_receive_kernel']['complete'])
            self.assertGreater(status['diagnostics']['udp_receive_kernel']['listener_dropped_packets'], 0)


if __name__ == '__main__': unittest.main()
