#!/usr/bin/env python3
import json
from pathlib import Path
import runpy
import unittest

compare = runpy.run_path(str(Path(__file__).with_name("telegram-worker-report.py")))["compare"]
RAY = "0123456789abcdef"
SESSION = {"id": 5, "route": "cloudflare_worker", "cf_ray": RAY, "worker": 2, "dc": 4,
           "is_media": True, "timeout": "no_byte_progress", "url": "private"}
FETCH = {"$metadata": {"rayId": RAY, "message": "private"},
         "$workers": {"eventType": "fetch", "outcome": "canceled"}}


class ReportTest(unittest.TestCase):
    def test_overlap_and_session_end(self):
        close = {"source": {"event": "d2o_tg_session_end", "ray": RAY.upper() + "-AMS",
                            "bytes_to_ws": 94, "ws_code": 1000, "reason": "ws_peer_close",
                            "headers": "private"}}
        result = compare([SESSION], [FETCH, FETCH, close])
        self.assertEqual((result["worker_rays"], result["matched_sessions"]), (1, 1))
        self.assertEqual(result["sessions"][0]["matches"], [
            {"outcome": "canceled"}, {"bytes_to_ws": 94, "ws_code": 1000, "reason": "ws_peer_close"}
        ])
        self.assertNotIn("private", json.dumps(result))

    def test_no_guessing_or_forwarding_arbitrary_messages(self):
        conflict = {"event": "d2o_tg_session_end", "ray": RAY, "reason": "tcp_eof",
                    "$metadata": {"rayId": "0" * 16}}
        rows = [SESSION, dict(SESSION, cf_ray=None), dict(SESSION, route="cloudflare_proxy")]
        events = [conflict, {"$metadata": {"requestId": RAY}, "$workers": FETCH["$workers"]},
                  {"event": "d2o_tg_session_end", "ray": RAY, "reason": "private", "ws_code": "private"}]
        result = compare(rows, events)
        self.assertEqual(len(result["sessions"]), 2)
        self.assertEqual(result["matched_sessions"], 0)
        self.assertNotIn("private", json.dumps(result))


if __name__ == "__main__":
    unittest.main()
