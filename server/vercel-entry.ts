import 'dotenv/config';
import { createAhmexApp } from './app.ts';

// Vercel Serverless Function entry point (bundled to api/index.js via `npm run build:api`)
const app = createAhmexApp();

export default app;
