// node build/run.mjs <WasmTests.wasm> — the compiler's Wasmecto runner, plus what this library imports from its host.
import "../js/provider.js";
import fs from "node:fs";
import { pathToFileURL } from "node:url";
// not among the package exports, so by path
import { globalImports } from "../node_modules/@fsharp-wasm/runtime/runtime/global.js";

const host = pathToFileURL(`${process.env.FSHARP_WASM_DIR}/tests/HostInterop/host.mjs`);
const { hostImports, compileOptions } = await import(host);
let instance;
const imports = { ...hostImports(() => instance), global: globalImports(), wasmecto: { writeLine: (line) => console.log(line) } };
({ instance } = await WebAssembly.instantiate(fs.readFileSync(process.argv[2]), imports, compileOptions));
process.exit(instance.exports.wasmecto_run() === 0 ? 0 : 1);
