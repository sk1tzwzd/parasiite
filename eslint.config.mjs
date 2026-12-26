import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";
import reactHooks from "eslint-plugin-react-hooks";

const eslintConfig = defineConfig([
  ...nextVitals,
  ...nextTs,
  {
    plugins: {
      "react-hooks": reactHooks,
    },
    rules: {
      // react-hooks v6 promotes this to an error, but it fires on the standard
      // (and React-endorsed) "fetch on mount" pattern — an async loader whose
      // setState calls run *after* an await, not as synchronous cascading
      // renders. Rewriting every client page to satisfy it risks SSR/hydration
      // regressions for no real benefit, so we keep it visible as a warning.
      "react-hooks/set-state-in-effect": "warn",
      // Honour the `_`-prefix convention for intentional discards (e.g. omitting
      // a key via `const { score: _score, ...rest } = obj`).
      "@typescript-eslint/no-unused-vars": [
        "warn",
        {
          argsIgnorePattern: "^_",
          varsIgnorePattern: "^_",
          caughtErrorsIgnorePattern: "^_",
          destructuredArrayIgnorePattern: "^_",
        },
      ],
    },
  },
  // Override default ignores of eslint-config-next.
  globalIgnores([
    // Default ignores of eslint-config-next:
    ".next/**",
    "out/**",
    "build/**",
    "next-env.d.ts",
    // Plain Node scripts (CommonJS) are run directly, not bundled with the app.
    "scripts/**",
  ]),
]);

export default eslintConfig;
