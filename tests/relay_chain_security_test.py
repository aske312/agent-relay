"""Source fences are enforced before any TCP/UDP upstream allocation."""
import unittest
from unittest.mock import Mock
from relay_agent_test import relay


class ChainSecurityTests(unittest.IsolatedAsyncioTestCase):
    def test_only_one_global_ipv4_is_an_approved_source(self):
        for value in ('0.0.0.0', '127.0.0.1', '10.0.0.1', '224.0.0.1', '8.8.8.8/24', '::1', None, ''):
            with self.assertRaises(relay.SecurityError): relay.route_source(value)
        config = dict(transport='tcp', listen_port=20000, target_ip='1.1.1.1', target_port=443, source_ip='8.8.8.8')
        self.assertEqual(relay.validate_route('chain', config)['source_ip'], '8.8.8.8')
        self.assertTrue(relay.route_permits_peer(config, '::ffff:8.8.8.8'))
        self.assertFalse(relay.route_permits_peer(config, '8.8.4.4'))
        self.assertFalse(relay.route_permits_peer(config, None))

    async def test_wrong_tcp_source_is_closed_before_admission(self):
        route = relay.RelayRoute(dict(transport='tcp', source_ip='8.8.8.8'))
        writer = Mock(); writer.get_extra_info.return_value = ('1.1.1.1', 12345)
        route.admit = Mock(side_effect=AssertionError('must not allocate'))
        await route.tcp_client(Mock(), writer)
        writer.close.assert_called_once()
        route.admit.assert_not_called()

    async def test_wrong_udp_source_cannot_create_or_reuse_a_session(self):
        route = relay.RelayRoute(dict(transport='udp', source_ip='8.8.8.8'))
        route.datagram_received(b'rejected', ('1.1.1.1', 12345))
        self.assertFalse(route.sessions); self.assertFalse(route.pending)
        self.assertEqual(route.sent, 0)


if __name__ == '__main__': unittest.main()
