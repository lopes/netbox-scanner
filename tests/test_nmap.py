import unittest

from nbs.nmap import Nmap


class TestRequest(unittest.TestCase):
    def test_api(self):

        nmap = Nmap("test", ["127.0.0.1/32"])
        self.assertIsInstance(nmap, Nmap)
        nmap.run()
        self.assertIsInstance(nmap.hosts, list)
        self.assertEqual(nmap.hosts[0][0], "127.0.0.1")
        self.assertEqual(nmap.hosts[0][1], "localhost")


class TestRunScansOnce(unittest.TestCase):
    def test_run_scans_once(self):
        nmap = Nmap("unknown", ["192.0.2.0/24"])
        calls = []

        def fake_scan():
            calls.append(1)
            return {"192.0.2.1": {"hostname": [{"name": "host.example"}]}}

        nmap.scan = fake_scan
        nmap.run()
        self.assertEqual(len(calls), 1)
        self.assertEqual(nmap.hosts, [("192.0.2.1", "host.example")])


if __name__ == '__main__':
    unittest.main()
