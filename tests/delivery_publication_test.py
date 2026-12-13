"""Exercise the private Git delivery ref with real Git and signature verification."""
import json
import shutil
import subprocess
import unittest
from unittest.mock import patch

import release_pipeline_test as pipeline

publisher = pipeline.module('private_delivery_publisher', 'scripts/publish-delivery.py')


@unittest.skipUnless(shutil.which('openssl'), 'OpenSSL required')
class DeliveryPublicationTests(unittest.TestCase):
    def setUp(self):
        self.fixture = pipeline.ReleasePipelineTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root, self.output, self.plan = self.fixture.root, self.fixture.output, self.fixture.plan
        self.remote = self.fixture.folder/'remote.git'
        subprocess.run(['git', 'init', '--bare', '--quiet', str(self.remote)], check=True)
        self.fixture.git('remote', 'add', 'origin', str(self.remote))
        key = self.fixture.folder/'signing.pem'
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'ED25519', '-out', str(key)], check=True, capture_output=True)
        public = subprocess.check_output(['openssl', 'pkey', '-in', str(key), '-pubout'])
        self.key = key.read_text()
        self.enterContext(patch.object(publisher, 'ROOT', self.root))
        self.enterContext(patch.object(publisher.updates, 'PUBLIC_KEY', public))

    def test_only_verified_signed_pair_is_published_without_visible_branches_or_releases(self):
        commit = publisher.publish(self.output, self.plan, self.key)
        reference = 'refs/notes/agent-updates-test'
        self.assertEqual(self.fixture.git('ls-remote', 'origin', reference).split()[0], commit)
        raw = subprocess.check_output(['git', '--git-dir', str(self.remote), 'show', reference+':metadata.json'])
        metadata = publisher.updates.signed_metadata(json.loads(raw), 'test')
        self.assertEqual(metadata['version'], self.plan['version'].removeprefix('v'))
        self.assertEqual(self.fixture.git('ls-remote', '--heads', 'origin'), '')
        self.assertEqual(self.fixture.git('ls-remote', '--tags', 'origin'), '')
        archive = subprocess.check_output(['git', '--git-dir', str(self.remote), 'show', reference+':relay-agent.tar.gz'])
        self.assertEqual(archive, (self.output/'relay-agent.tar.gz').read_bytes())
        publisher.publish(self.output, self.plan, self.key)

    def test_tampered_package_and_wrong_signing_key_do_not_change_remote_ref(self):
        publisher.publish(self.output, self.plan, self.key)
        reference = 'refs/notes/agent-updates-test'
        before = self.fixture.git('ls-remote', 'origin', reference)
        archive = self.output/'relay-agent.tar.gz'
        original = archive.read_bytes()
        archive.write_bytes(b'changed')
        with self.assertRaises(ValueError): publisher.publish(self.output, self.plan, self.key)
        archive.write_bytes(original)
        with patch.object(publisher.updates, 'PUBLIC_KEY', b'invalid public key'):
            with self.assertRaises(subprocess.CalledProcessError): publisher.publish(self.output, self.plan, self.key)
        self.assertEqual(self.fixture.git('ls-remote', 'origin', reference), before)

    def test_full_bootstrap_is_signed_and_published_with_update_in_the_same_git_tree(self):
        publisher.publish(self.output, self.plan, self.key, bootstrap=self.output)
        reference = 'refs/notes/agent-updates-test'
        def read(name): return subprocess.check_output(['git', '--git-dir', str(self.remote), 'show', reference+':'+name])
        metadata = publisher.updates.signed_metadata(json.loads(read('bootstrap-metadata.json')), 'test')
        self.assertEqual(metadata['digest'], publisher.delivery_delta.sha256(self.output/'relay-agent.tar.gz'))
        self.assertEqual(read('relay-agent-bootstrap.tar.gz'), (self.output/'relay-agent.tar.gz').read_bytes())
        self.assertEqual(metadata['commit'], self.plan['commit'])

    def test_older_candidate_cannot_replace_newer_delivery(self):
        publisher.publish(self.output, self.plan, self.key)
        old = self.plan
        (self.root/'changed').write_text('next candidate')
        self.fixture.commit()
        self.fixture.git('tag', old['tag'], old['commit'])
        new = pipeline.planner.release_plan(self.root)
        pipeline.builder.build_release(self.root, self.output, new)
        publisher.publish(self.output, new, self.key)
        # Rebuild the old tree to exercise a rerun of an older publisher plan.
        self.fixture.git('checkout', '--quiet', '--detach', old['commit'])
        pipeline.builder.build_release(self.root, self.output, old)
        before = self.fixture.git('ls-remote', 'origin', 'refs/notes/agent-updates-test')
        with self.assertRaisesRegex(ValueError, 'downgrade'):
            publisher.publish(self.output, old, self.key)
        self.assertEqual(self.fixture.git('ls-remote', 'origin', 'refs/notes/agent-updates-test'), before)


if __name__ == '__main__': unittest.main()
