// Vite's ?raw imports (worker.ts imports ../install.sh as text).
declare module "*?raw" {
  const text: string;
  export default text;
}
