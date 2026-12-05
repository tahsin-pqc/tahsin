// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
export default [
  {
    files: ["src/**/*.js", "build.js", "build-esm.js", "cli.js", "gen-pages.js", "dev-page.js", "csp.js", "check-repro.js", "attestation-core.js", "attestation-build.js", "tests/**/*.js"],
    ignores: ["tahsin.mjs", "tahsin-0.4.0.mjs", "index.html", "tests/fixtures/**"],
    languageOptions: {
      ecmaVersion: 2023,
      sourceType: "module",
      globals: {
        window: "readonly", TahsinI18n: "readonly", document: "readonly", navigator: "readonly", location: "readonly",
        localStorage: "readonly", sessionStorage: "readonly", fetch: "readonly", console: "readonly",
        setTimeout: "readonly", clearTimeout: "readonly", setInterval: "readonly", clearInterval: "readonly",
        Blob: "readonly", URL: "readonly", URLSearchParams: "readonly", File: "readonly", FileReader: "readonly",
        FormData: "readonly", TextEncoder: "readonly", TextDecoder: "readonly", crypto: "readonly",
        performance: "readonly", requestAnimationFrame: "readonly", alert: "readonly", confirm: "readonly",
        WebAssembly: "readonly", atob: "readonly", btoa: "readonly", queueMicrotask: "readonly",
        AbortController: "readonly", AbortSignal: "readonly", Request: "readonly",
        structuredClone: "readonly", getComputedStyle: "readonly", matchMedia: "readonly",
        ResizeObserver: "readonly", MutationObserver: "readonly", IntersectionObserver: "readonly",
        HTMLElement: "readonly", Node: "readonly", Event: "readonly", CustomEvent: "readonly",
        DOMParser: "readonly", XMLHttpRequest: "readonly", Image: "readonly", globalThis: "readonly",
        require: "readonly", module: "readonly", exports: "readonly", process: "readonly",
        __dirname: "readonly", __filename: "readonly", Buffer: "readonly"
      }
    },
    rules: {
      "no-undef": "error",
      "no-dupe-keys": "error",
      "no-dupe-args": "error",
      "no-duplicate-case": "error",
      "no-unreachable": "error",
      "no-cond-assign": "error",
      "no-self-assign": "error",
      "no-self-compare": "error",
      "valid-typeof": "error",
      "no-fallthrough": "error",
      "use-isnan": "error",
      "no-unsafe-negation": "error",
      "no-compare-neg-zero": "error",
      "no-obj-calls": "error",
      "no-sparse-arrays": "error",
      "no-control-regex": "off",
      "no-redeclare": "error",
      "no-constant-condition": ["error", { checkLoops: false }]
    }
  }
];
