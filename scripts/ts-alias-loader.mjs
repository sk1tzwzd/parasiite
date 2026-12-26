import { pathToFileURL } from "node:url";
import path from "node:path";

const root = path.resolve(process.cwd());

export async function resolve(specifier, context, nextResolve) {
  if (specifier.startsWith("@/")) {
    return nextResolve(pathToFileURL(path.join(root, "src", `${specifier.slice(2)}.ts`)).href, context);
  }
  if (specifier.startsWith(".") && !path.extname(specifier) && context.parentURL?.startsWith("file:")) {
    try {
      return await nextResolve(new URL(`${specifier}.ts`, context.parentURL).href, context);
    } catch (error) {
      if (error?.code !== "ERR_MODULE_NOT_FOUND") throw error;
      return nextResolve(new URL(`${specifier}/index.ts`, context.parentURL).href, context);
    }
  }
  return nextResolve(specifier, context);
}
