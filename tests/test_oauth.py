from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from coding_tools_mcp.oauth import OAuthClientRegistry


class OAuthClientRegistryPersistenceTests(unittest.TestCase):
    def test_public_and_confidential_clients_survive_restart(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "oauth-clients.json"
            registry = OAuthClientRegistry(store)
            public = registry.register(
                {
                    "client_name": "ChatGPT",
                    "redirect_uris": ["https://chatgpt.com/connector/oauth/callback"],
                    "token_endpoint_auth_method": "none",
                }
            )
            confidential = registry.register(
                {
                    "client_name": "Confidential test client",
                    "redirect_uris": ["http://127.0.0.1/callback"],
                    "token_endpoint_auth_method": "client_secret_post",
                }
            )

            restored = OAuthClientRegistry(store)

            self.assertIsNotNone(restored.get(public["client_id"]))
            self.assertTrue(
                restored.authenticates(
                    confidential["client_id"],
                    confidential["client_secret"],
                    "client_secret_post",
                )
            )
            persisted_text = store.read_text(encoding="utf-8")
            self.assertNotIn(confidential["client_secret"], persisted_text)
            self.assertNotIn('"client_secret"', persisted_text)

    def test_corrupt_store_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "oauth-clients.json"
            store.write_text(json.dumps({"version": 999, "clients": []}), encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "unsupported format"):
                OAuthClientRegistry(store)


if __name__ == "__main__":
    unittest.main()
