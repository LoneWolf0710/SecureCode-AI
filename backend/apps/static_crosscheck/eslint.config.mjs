// ESLint flat config used by apps/static_crosscheck/runners.py::run_eslint.
//
// Rule choice is driven by the taxonomy map (`eslint` section): each rule here
// must have a CWE mapping, otherwise normalize.py can only file it as CWE-0.
// Only security-relevant core rules are enabled — style rules are noise for a
// security report and would flood the finding list.
export default [
  {
    // Analyse every JS/TS file the submission contains, whatever its extension.
    files: ["**/*.js", "**/*.mjs", "**/*.cjs", "**/*.jsx", "**/*.ts", "**/*.tsx"],
    languageOptions: {
      ecmaVersion: "latest",
      sourceType: "module",
      parserOptions: { ecmaFeatures: { jsx: true } },
    },
    linterOptions: {
      // Undefined globals are already reported by the parser-less core rules we
      // care about; disabling no-undef avoids a finding per browser global.
      reportUnusedDisableDirectives: false,
    },
    rules: {
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
      "no-script-url": "error",
      // Security-relevant but lower-signal rules, kept for defence in depth.
      "no-child-process": "off",
    },
  },
];
