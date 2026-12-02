// Importar antes de carregar src/ com `await import(...)`.
import { register } from "node:module";
register("./_hooks.mjs", import.meta.url);
