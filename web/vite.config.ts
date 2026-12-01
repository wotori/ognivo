import { defineConfig } from "vite";

export default defineConfig({
  root: "local",
  base: "./",
  build: {
    outDir: "../dist-local",
    emptyOutDir: true,
    cssCodeSplit: false,
    modulePreload: false,
    assetsInlineLimit: 0,
    rolldownOptions: {
      output: {
        entryFileNames: "app.js",
        assetFileNames: (asset) =>
          asset.names.some((name) => name.endsWith(".css")) ? "style.css" : "assets/[name]-[hash][extname]",
      },
    },
  },
});
