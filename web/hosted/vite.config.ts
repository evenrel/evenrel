import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vite";

export default defineConfig({
  base: "/oidc/",
  plugins: [tailwindcss()],
  build: {
    outDir: "../dist/hosted",
    emptyOutDir: true,
  },
});
