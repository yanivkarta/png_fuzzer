import os
import unittest
import shutil
import subprocess
import platform
import tempfile
import time
import json
from infect_png_fuzzer import (
    inject_payload_with_leaks, 
    IEND_CHUNK, 
    generate_base_png, 
    leak_addresses,
    monitor_syslog,
    ensure_png_consumer_built,
    start_netcat_listener,
    log_validated_payload_to_tensorboard,
    is_process_defunct,
    gracefully_shutdown_process,
    _atomic_json_write,
    _load_json_state,
)

class TestInfectFuzzer(unittest.TestCase):
    def setUp(self):
        self.test_dir = "test_fuzz_tmp"
        os.makedirs(self.test_dir, exist_ok=True)
        self.test_png = os.path.join(self.test_dir, "test.png")
        generate_base_png(self.test_png)
        
        # Ensure png_consumer is compiled for leak_addresses
        ensure_png_consumer_built()

        # Create a dummy fuzzing_trajectory.csv for testing load_fuzzing_history
        self.dummy_csv_path = os.path.join(self.test_dir, "fuzzing_trajectory.csv")
        with open(self.dummy_csv_path, "w") as f:
            f.write("timestamp,original_file,viewer,fuzz_type,payload_offset,trigger_offset_attempted,status,reason,retry_attempt\n")
            f.write(f"1678886400,{os.path.abspath(self.test_png)},eog,uaf,100,0,CRASHED,segfault,0\n")
            f.write(f"1678886401,{os.path.abspath(self.test_png)},firefox,overflow,200,0,SUCCESS,,0\n")

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)
        if os.path.exists("base_leak.png"):
            os.remove("base_leak.png")

    def test_generate_base_png(self):
        self.assertTrue(os.path.exists(self.test_png))
        with open(self.test_png, 'rb') as f:
            header = f.read(8)
            self.assertEqual(header, b'\x89PNG\r\n\x1a\n')
            f.seek(-8, os.SEEK_END)
            footer = f.read(8)
            self.assertEqual(footer, IEND_CHUNK)

    def test_get_png_consumer_compile_command_uses_arm_flags(self):
        from infect_png_fuzzer import get_png_consumer_compile_command

        cmd = get_png_consumer_compile_command(
            source_path="png_consumer.c",
            output_path="/tmp/png_consumer_test",
            machine="aarch64"
        )

        self.assertIn("-march=armv8-a", cmd)
        self.assertIn("png_consumer.c", cmd)
        self.assertIn("/tmp/png_consumer_test", cmd)

    def test_leak_addresses(self):
        leaks = leak_addresses()
        self.assertIsInstance(leaks, dict)
        # We expect at least some addresses to be leaked if png_consumer is working
        if leaks:
            self.assertIn("system", leaks)
            self.assertIn("payload", leaks)

    def test_inject_payload_uaf(self):
        leaks = {"system": 0x12345678, "payload": 0x87654321}
        payload = "logger 'test_uaf'"
        success = inject_payload_with_leaks(self.test_png, payload, fuzz_type="uaf", leaks=leaks)
        self.assertTrue(success)
        
        with open(self.test_png, 'rb') as f:
            content = f.read()
        
        self.assertIn(b"UAF_Alloc", content)
        self.assertIn(b"UAF_Free", content)
        self.assertIn(b"UAF_Spray", content)
        self.assertIn(b"UAF_Use", content)
        self.assertIn(b"FITNESS_OK", content)

    def test_inject_payload_overflow(self):
        success = inject_payload_with_leaks(self.test_png, "logger 'test_ovf'", fuzz_type="overflow")
        self.assertTrue(success)
        
        with open(self.test_png, 'rb') as f:
            content = f.read()
        
        self.assertIn(b"ovfW", content)
        self.assertIn(b"FITNESS_OK", content)

    def test_syslog_monitoring_logic(self):
        """Tests the syslog monitoring function with a local logger call."""
        unique_id = f"test_fuzz_unit_{int(time.time())}"
        # Trigger a log entry
        try:
            subprocess.run(["logger", unique_id], check=True)
            # Check if we can find it
            found = monitor_syslog(unique_id, timeout=5)
            self.assertIsNotNone(found, "Could not find log entry in syslog. Ensure you have read access to /var/log/syslog.")
        except subprocess.CalledProcessError:
            self.skipTest("logger command not available")
        except PermissionError:
            self.skipTest("No permission to read /var/log/syslog")

    def test_start_netcat_listener_closes_unused_log_handle(self):
        with unittest.mock.patch("infect_png_fuzzer.shutil.which", side_effect=lambda name: "/usr/bin/nc" if name in {"ncat", "nc", "netcat"} else None):
            with unittest.mock.patch("infect_png_fuzzer.subprocess.Popen") as popen_mock:
                proc = unittest.mock.Mock()
                proc.poll.return_value = None
                popen_mock.return_value = proc

                _, _, log_handle = start_netcat_listener(port=24544, log_dir=self.test_dir, use_async=False)

                self.assertTrue(log_handle is None or getattr(log_handle, "closed", False))

    def test_log_validated_payload_to_tensorboard_closes_image_handle(self):
        writer = unittest.mock.Mock()
        fake_image = unittest.mock.Mock()
        fake_image.__enter__ = unittest.mock.Mock(return_value=fake_image)
        fake_image.__exit__ = unittest.mock.Mock(return_value=None)

        with unittest.mock.patch("infect_png_fuzzer.Image.open", return_value=fake_image):
            with unittest.mock.patch("infect_png_fuzzer.transforms.ToTensor") as to_tensor:
                to_tensor.return_value = lambda img: img
                log_validated_payload_to_tensorboard(writer, self.test_png, "eog", "overflow", 1)

        fake_image.close.assert_called_once()

    def test_atomic_fuzz_state_round_trip(self):
        state_path = os.path.join(self.test_dir, "state.json")
        state = {"completed": ["file\x1fviewer\x1ffuzz"]}
        _atomic_json_write(state_path, state)
        self.assertEqual(_load_json_state(state_path), state)
        self.assertFalse(os.path.exists(f"{state_path}.{os.getpid()}.tmp"))

    def test_gracefully_shutdown_process_terminates_and_waits(self):
        process = unittest.mock.Mock()
        process.poll.return_value = None
        gracefully_shutdown_process(process)
        process.terminate.assert_called_once_with()
        process.wait.assert_called_once()

    def test_is_process_defunct_handles_missing_pid(self):
        self.assertFalse(is_process_defunct(-1))

if __name__ == "__main__":
    unittest.main()
