// Resolvedor só dos testes: o código importa módulos TypeScript sem extensão.
import { existsSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";

export async function resolve(especificador, contexto, proximo) {
  if (/^\.\.?\//.test(especificador) && contexto.parentURL?.startsWith("file:")) {
    const alvo = fileURLToPath(new URL(especificador, contexto.parentURL));
    if (!/\.\w+$/.test(alvo) && existsSync(alvo + ".ts")) return proximo(pathToFileURL(alvo + ".ts").href, contexto);
  }
  return proximo(especificador, contexto);
}
