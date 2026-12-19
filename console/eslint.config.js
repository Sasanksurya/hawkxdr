import js from "@eslint/js";
import reactHooks from "eslint-plugin-react-hooks";
import tseslint from "typescript-eslint";

const NO_STORE = "The console keeps the token and the data in memory only.";
const NO_HTML = "Untrusted text is rendered as text only.";

export default tseslint.config(
  { ignores: ["dist", "eslint.config.js"] },
  js.configs.recommended,
  ...tseslint.configs.strictTypeChecked,
  reactHooks.configs.flat.recommended,
  {
    languageOptions: {
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    rules: {
      "no-console": "error",
      "no-eval": "error",
      "no-new-func": "error",
      "@typescript-eslint/restrict-template-expressions": ["error", { allowNumber: true }],
    },
  },
  {
    files: ["src/**/*.{ts,tsx}"],
    ignores: ["src/**/*.test.{ts,tsx}", "src/testing.ts"],
    rules: {
      "no-restricted-globals": [
        "error",
        ...["localStorage", "sessionStorage", "indexedDB", "caches"].map((name) => ({
          name,
          message: NO_STORE,
        })),
      ],
      "no-restricted-properties": [
        "error",
        { property: "localStorage", message: NO_STORE },
        { property: "sessionStorage", message: NO_STORE },
        { property: "indexedDB", message: NO_STORE },
        { object: "document", property: "cookie", message: NO_STORE },
        { object: "document", property: "write", message: NO_HTML },
      ],
      "no-restricted-syntax": [
        "error",
        { selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']", message: NO_HTML },
        { selector: "Property[key.name='dangerouslySetInnerHTML']", message: NO_HTML },
        {
          selector:
            "MemberExpression[property.name=/^(innerHTML|outerHTML|insertAdjacentHTML|srcdoc)$/]",
          message: NO_HTML,
        },
      ],
    },
  },
);
