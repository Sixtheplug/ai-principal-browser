import { getQuickJS } from "quickjs-emscripten";

process.on("message", async (msg) => {
  if (!msg || typeof msg !== "object") return;
  const {
    code = "",
    inputJson = "null",
    globalsJson = null,
    memoryLimitBytes = 16 * 1024 * 1024,
    maxStackSizeBytes = 512 * 1024,
  } = msg;

  let rt = null;
  let ctx = null;
  try {
    const QuickJS = await getQuickJS();
    rt = QuickJS.newRuntime();
    rt.setMemoryLimit(Number(memoryLimitBytes));
    rt.setMaxStackSize(Number(maxStackSizeBytes));
    ctx = rt.newContext();

    const prelude = globalsJson
      ? `const __globals = JSON.parse(${JSON.stringify(globalsJson)});`
      : "";
    const wrapped = `"use strict";
${prelude}
const __input = JSON.parse(${JSON.stringify(inputJson)});
const __fn = (${String(code)});
if (typeof __fn !== "function") { throw new Error("EXPORT_MUST_BE_FUNCTION"); }
const __out = __fn(__input);
JSON.stringify(__out === undefined ? null : __out);`;

    const evalRes = ctx.evalCode(wrapped, "isolated-sandbox.js");
    if (evalRes.error) {
      const errDump = ctx.dump(evalRes.error);
      evalRes.error.dispose();
      const errMsg =
        errDump && typeof errDump === "object"
          ? errDump.message || JSON.stringify(errDump)
          : String(errDump);
      process.send?.({ ok: false, error: errMsg });
      return;
    }

    const resultJson = ctx.getString(evalRes.value);
    evalRes.value.dispose();
    process.send?.({ ok: true, resultJson });
  } catch (err) {
    process.send?.({ ok: false, error: err?.message || String(err) });
  } finally {
    try {
      ctx?.dispose();
    } catch {}
    try {
      rt?.dispose();
    } catch {}
  }
});
