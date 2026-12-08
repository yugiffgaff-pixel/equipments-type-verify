import unittest

from lanprobe.fingerprint import judge, sample_evidence
from lanprobe.models import Evidence
from lanprobe.oui import get_oui_db, is_locally_administered, lookup_vendor, normalize_mac


class OuiTests(unittest.TestCase):
    def test_known_assignments_and_longer_prefix(self):
        db = get_oui_db()
        self.assertIn("Cisco", db.lookup("00:00:0C:11:22:33"))
        self.assertIn("Apple", db.lookup("00:03:93:10:20:30"))
        self.assertIn("Converging Systems", db.lookup("00:1B:C5:00:0A:11"))
        self.assertIn("OpenRB.com", db.lookup("00:1B:C5:00:1A:11"))
        self.assertEqual(db.lookup("00:1B:C5:00:5F:01"), "")

    def test_random_mac_is_not_looked_up(self):
        mac = normalize_mac("02-00-00-00-00-11")
        self.assertTrue(is_locally_administered(mac))
        self.assertEqual(lookup_vendor(mac), "")
        self.assertEqual(normalize_mac("00-00-00-00-00-00"), "")
        self.assertEqual(normalize_mac("01:00:5e:00:00:16"), "")


class FingerprintTests(unittest.TestCase):
    def test_samples_cover_the_table_columns(self):
        rows = [judge(item) for item in sample_evidence()]
        by_ip = {item.ip: item for item in rows}

        router = by_ip["192.168.1.1"]
        self.assertEqual(router.device_type, "路由器/网关")
        self.assertIn("Archer", router.model)
        self.assertGreaterEqual(router.confidence, 80)

        windows = by_ip["192.168.1.20"]
        self.assertEqual(windows.device_type, "Windows 电脑")
        self.assertGreaterEqual(windows.confidence, 75)

        printer = by_ip["192.168.1.30"]
        self.assertEqual(printer.device_type, "网络打印机")
        self.assertEqual(printer.model, "HP LaserJet MFP M428fdw")
        self.assertGreaterEqual(printer.confidence, 80)

        camera = by_ip["192.168.1.40"]
        self.assertEqual(camera.device_type, "网络摄像头")
        self.assertIn("DS-2CD2143G2-I", camera.model)
        self.assertGreaterEqual(camera.confidence, 80)

        phone = by_ip["192.168.1.50"]
        self.assertEqual(phone.device_type, "手机/平板")
        self.assertIn("iPhone", phone.model)
        self.assertGreaterEqual(phone.confidence, 75)

        nas = by_ip["192.168.1.60"]
        self.assertEqual(nas.device_type, "网络存储")
        self.assertIn("群晖", nas.model)
        self.assertGreaterEqual(nas.confidence, 75)

        unknown = by_ip["192.168.1.70"]
        self.assertEqual(unknown.device_type, "未知设备")
        self.assertEqual(unknown.model, "未知")
        self.assertLess(unknown.confidence, 45)
        self.assertTrue(any("随机 MAC" in item for item in unknown.observations))

    def test_chipset_vendor_alone_stays_unknown(self):
        info = judge(Evidence(ip="192.168.1.9", mac="3C:FD:FE:11:22:33", vendor="Intel Corporate"))
        self.assertEqual(info.device_type, "未知设备")
        self.assertEqual(info.model, "未知")
        self.assertTrue(any("Intel" in item for item in info.observations))

    def test_apple_mac_alone_is_not_called_a_phone(self):
        info = judge(Evidence(ip="192.168.1.8", mac="00:03:93:10:20:30", vendor="Apple, Inc."))
        self.assertEqual(info.device_type, "苹果设备")
        self.assertLess(info.confidence, 70)
        self.assertGreaterEqual(info.confidence, 45)

    def test_confidence_drops_when_two_types_are_close(self):
        info = judge(
            Evidence(
                ip="192.168.1.77",
                open_ports=[445, 554],
            )
        )
        self.assertLessEqual(info.confidence, 62)
        self.assertIn(info.device_type, {"Windows 电脑", "网络摄像头"})


if __name__ == "__main__":
    unittest.main()
