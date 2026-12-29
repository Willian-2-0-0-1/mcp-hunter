import type { HunterTool } from "./types.js";
import { shellExec } from "./shell.js";
import { fsRead, fsWrite, fsList } from "./fs.js";
import { httpRequest } from "./http.js";
import { jsonExtract, regexScan } from "./utils.js";
import { ADOPT_TOOLS } from "./adopt.js";

/** Catálogo completo do Hunter: 7 tools base + 8 tools do bloco ADOPT. */
export const ALL_TOOLS: HunterTool[] = [
  shellExec,
  fsRead,
  fsWrite,
  fsList,
  httpRequest,
  jsonExtract,
  regexScan,
  ...ADOPT_TOOLS,
];

export type { HunterTool } from "./types.js";
export { defineTool } from "./types.js";
