import { defineConfig } from "tsup";

export default defineConfig({
  entry: {
    index: "src/index.ts",
    hono: "src/hono.ts",
    express: "src/express.ts",
    proxy: "src/proxy.ts",
    "better-auth": "src/better-auth.ts",
  },
  format: ["cjs", "esm"],
  dts: true,
  clean: true,
  minify: false,
  external: ["better-auth", "hono", "express"],
});
