import unittest

from verify_distribution import verify_identity


class DistributionTest(unittest.TestCase):
    def setUp(self):
        self.bundle = 'org.example.bench'
        self.team = 'ZZZZZZZZZZ'
        self.app_id = 'ABCDEF1234.' + self.bundle
        self.group = 'ShorebirdInstallationKeyAccessGroup'
        self.info = {'CFBundleIdentifier': self.bundle, self.group: self.app_id}
        self.signed = {
            'application-identifier': self.app_id,
            'com.apple.developer.team-identifier': self.team,
            'get-task-allow': False,
        }

    def verify(self):
        return verify_identity(self.info, self.signed, self.bundle, self.team)

    def test_app_id_prefix_can_differ_from_team(self):
        self.assertEqual(self.verify()['application_identifier'], self.app_id)

    def test_rejects_wrong_group(self):
        for value in [None, '', '$(AppIdentifierPrefix)' + self.bundle,
                      self.team + '.' + self.bundle, self.app_id.lower()]:
            self.info[self.group] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.verify()

    def test_rejects_qualified_group(self):
        self.info[self.group + '~iphone'] = self.app_id
        with self.assertRaises(ValueError):
            self.verify()

    def test_rejects_wrong_signed_identity_or_debug(self):
        for key, value in [('application-identifier', 'ABCDEF1234.*'),
                           ('com.apple.developer.team-identifier', 'ABCDEF1234'),
                           ('get-task-allow', True)]:
            current = self.signed[key]
            self.signed[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify()
            self.signed[key] = current
