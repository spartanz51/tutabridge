"""Exercise the dashboard login hook without starting Tauri or contacting Tuta."""

from pathlib import Path
import shutil
import subprocess
import unittest


UI = Path(__file__).resolve().parents[2] / "ui"


@unittest.skipUnless(shutil.which("node") and (UI / "node_modules/typescript").exists(),
                     "Requires Node.js and the UI dependencies")
class FirstLoginTest(unittest.TestCase):
    def test_only_a_successful_login_updates_the_username(self):
        subprocess.run(["node", "-e", r"""
const assert = require("node:assert/strict");
const ts = require("typescript");
const source = require("node:fs").readFileSync("src/hooks/useBridge.ts", "utf8");
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 }
});
const state = [];
let index;
const react = {
  useCallback: fn => fn,
  useRef: current => ({current}),
  useEffect: () => {},
  useState(initial) {
    const i = index++;
    if (!(i in state)) state[i] = initial;
    return [state[i], value => {
      state[i] = typeof value === "function" ? value(state[i]) : value;
    }];
  }
};
async function invoke(cmd, args) {
  if (cmd === "save_config") return args.config;
  if (cmd === "has_saved_session") return {available: false, warning: null};
  if (cmd === "start_bridge") {
    if (args.email === "typo@example.org") throw Error("Login failed");
    return "correct@example.org";
  }
  if (cmd === "get_status") return "Running";
  if (cmd === "get_stats") return {clients: []};
}
const hooks = {};
require("node:vm").runInNewContext(outputText, {
  exports: hooks, require: name => name === "react" ? react : {invoke}
});
function render() { index = 0; return hooks.useBridge(); }
(async () => {
  await render().saveConfig({email: "", imap_port: 2143});
  await render().startBridge("fixture", "typo@example.org");
  assert.equal(render().config.email, "");
  await render().startBridge("fixture", "Correct@example.org");
  assert.equal(render().config.email, "correct@example.org");
  assert.equal(render().config.imap_port, 2143);
})();
"""], cwd=UI, check=True)
