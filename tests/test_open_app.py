
import base64
import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from remote_builder_mcp import server


class WindowsAppLauncherTests(unittest.TestCase):
    def test_appx_resolution_payload_and_metadata(self):
        expected={"launched":True,"launch_method":"appx","resolved_executable":None,"app_id":"5319275A.WhatsAppDesktop_cv1g1gvanyjgm!App"}
        completed=SimpleNamespace(returncode=0,stdout=json.dumps(expected)+"\n",stderr="")
        with patch.object(server.subprocess,"run",return_value=completed) as run:
            result=server._launch_windows_app("whatsapp",None,[],Path.cwd())
        self.assertTrue(result["launched"])
        self.assertEqual(result["launch_method"],"appx")
        self.assertEqual(result["app_id"],expected["app_id"])
        argv=run.call_args.args[0]
        script=base64.b64decode(argv[-1]).decode("utf-16-le")
        self.assertIn("Get-StartApps",script)
        self.assertIn("shell:AppsFolder",script)
        token=script.split("FromBase64String('",1)[1].split("')",1)[0]
        payload=json.loads(base64.b64decode(token))
        self.assertEqual(payload["target"],"whatsapp")


    def test_uri_scheme_uses_windows_shell_protocol_activation(self):
        expected = {"launched": True, "launch_method": "uri_protocol", "resolved_executable": None, "app_id": None}
        completed = SimpleNamespace(returncode=0, stdout=json.dumps(expected) + "\n", stderr="")
        with patch.object(server.subprocess, "run", return_value=completed) as run:
            result = server._launch_windows_app("mailto:user@example.com", None, [], Path.cwd())
        self.assertTrue(result["launched"])
        self.assertEqual(result["launch_method"], "uri_protocol")
        script = base64.b64decode(run.call_args.args[0][-1]).decode("utf-16-le")
        self.assertIn("Start-Process -FilePath $t", script)
        self.assertIn("A-Za-z0-9+.-]*:", script)

    def test_arguments_are_encoded_as_data_not_powershell_source(self):
        argument = "value'; Start-Process calc; '"
        completed = SimpleNamespace(returncode=0, stdout='{"launched":true,"launch_method":"appx"}\n', stderr="")
        with patch.object(server.subprocess, "run", return_value=completed) as run:
            server._launch_windows_app("whatsapp", None, [argument], Path.cwd())
        script = base64.b64decode(run.call_args.args[0][-1]).decode("utf-16-le")
        self.assertNotIn(argument, script)
        token = script.split("FromBase64String('", 1)[1].split("')", 1)[0]
        self.assertEqual(json.loads(base64.b64decode(token))["args"], [argument])


if __name__=="__main__":
    unittest.main()
