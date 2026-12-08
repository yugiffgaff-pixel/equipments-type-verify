import os
import unittest


class AppSmokeTests(unittest.TestCase):
    def test_example_rows_use_the_four_columns(self):
        if not os.environ.get("DISPLAY"):
            self.skipTest("没有图形界面")
        from lanprobe.app import App

        app = App()
        try:
            app.load_examples()
            app.update_idletasks()
            headings = [app.tree.heading(column)["text"] for column in ("ip", "device_type", "model", "confidence")]
            self.assertEqual(headings, ["设备IP地址", "设备类型", "设备型号", "置信度"])
            rows = app.tree.get_children()
            self.assertGreaterEqual(len(rows), 6)
            ip, device_type, model, confidence = app.tree.item(rows[0], "values")
            self.assertTrue(ip)
            self.assertTrue(device_type)
            self.assertTrue(model)
            self.assertTrue(confidence.endswith("%"))
            app.tree.selection_set(rows[0])
            app._on_select()
            detail = app.detail.get("1.0", "end")
            self.assertIn("设备类型", detail)
            self.assertIn("置信度", detail)
        finally:
            app.destroy()


if __name__ == "__main__":
    unittest.main()
